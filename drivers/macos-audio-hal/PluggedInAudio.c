/*
 * PluggedInAudio.driver — macOS CoreAudio AudioServerPlugIn virtual microphone.
 *
 * Architecture (zero shm_open, zero LaunchDaemon, zero sandbox exceptions):
 *   Hidden companion output device ("Plugged-In Microphone Feed")
 *       -> DoIOOperation(WriteMix) -> lock-free in-plugin PluggedInHalRing
 *       -> DoIOOperation(ReadInput) -> Public input device ("Plugged-In Microphone")
 *
 * Custom property kPluggedInPropertyClearRing ('picl') on the hidden feed device
 * clears the in-plugin ring synchronously via plugged_in_hal_ring_clear().
 * In CoreAudio's AudioServerPlugIn host RPC layer, custom properties are marshalled
 * as CFPropertyListRef (we accept a CFNumberRef wrapping UInt32/SInt32, and also
 * accept raw sizeof(UInt32) for direct in-process calls).
 */

#include "plugged_in_hal_ring.h"

#include <CoreAudio/AudioServerPlugIn.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

/* Custom settable property on the hidden feed device to silence immediately. */
#define kPluggedInPropertyClearRing 0x7069636cU /* 'picl' */
/* Frozen AudioHardware.h selector (avoid including client HAL header in plugin). */
#define kPluggedInStreamConfigurationSelector 0x736c6179U /* 'slay' */

#define kPluggedInSampleRate 48000.0
#define kPluggedInChannels 1U
#define kPluggedInZeroTimeStampPeriod 16384U /* >= 10923 required by AudioServerPlugIn.h */
#define kPluggedInClockDomain 0x70696364U    /* 'picd' */
#define kPluggedInSafetyOffsetFrames 240U    /* 5 ms at 48 kHz */

#define kPluggedInMicName CFSTR("Plugged-In Microphone")
#define kPluggedInMicUID CFSTR("dev.fairlycertain.plugged-in.mic.in")
#define kPluggedInMicModelUID CFSTR("dev.fairlycertain.plugged-in.mic.model")

#define kPluggedInFeedName CFSTR("Plugged-In Microphone Feed")
#define kPluggedInFeedUID CFSTR("dev.fairlycertain.plugged-in.mic.feed")
#define kPluggedInFeedModelUID CFSTR("dev.fairlycertain.plugged-in.mic.feed.model")

#define kPluggedInManufacturer CFSTR("Fairly Certain")

enum {
    kObjectID_PlugIn = kAudioObjectPlugInObject, /* 1 */
    kObjectID_MicDevice = 2,
    kObjectID_MicStream = 3,
    kObjectID_FeedDevice = 4,
    kObjectID_FeedStream = 5,
};

static PluggedInHalRing g_ring;
static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_state_mutex = PTHREAD_MUTEX_INITIALIZER;
static _Atomic UInt32 g_ref_count = 0U;
static AudioServerPlugInHostRef g_host = NULL;

/* Monotonic shared sample clock anchored when IO starts (RT-readable via atomics). */
static _Atomic uint64_t g_anchor_host_time = 0ULL;
static _Atomic uint64_t g_clock_seed = 1ULL;
static double g_host_ticks_per_frame = 1.0;
static uint32_t g_mic_io_clients = 0U;
static uint32_t g_feed_io_clients = 0U;
static _Atomic bool g_mic_is_running = false;
static _Atomic bool g_feed_is_running = false;

static void init_globals_once(void) {
    plugged_in_hal_ring_init(&g_ring);
    mach_timebase_info_data_t tb = {1U, 1U};
    if (mach_timebase_info(&tb) == KERN_SUCCESS && tb.numer > 0U) {
        g_host_ticks_per_frame =
            ((double)tb.denom / (double)tb.numer) * (1000000000.0 / kPluggedInSampleRate);
    }
    atomic_store_explicit(&g_anchor_host_time, mach_absolute_time(), memory_order_release);
}

static AudioStreamBasicDescription make_mono_f32_format(void) {
    AudioStreamBasicDescription fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.mSampleRate = kPluggedInSampleRate;
    fmt.mFormatID = kAudioFormatLinearPCM;
    fmt.mFormatFlags = kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked;
    fmt.mBytesPerPacket = (UInt32)sizeof(float) * kPluggedInChannels;
    fmt.mFramesPerPacket = 1U;
    fmt.mBytesPerFrame = (UInt32)sizeof(float) * kPluggedInChannels;
    fmt.mChannelsPerFrame = kPluggedInChannels;
    fmt.mBitsPerChannel = 32U;
    return fmt;
}

static bool is_device_object(AudioObjectID id) {
    return id == kObjectID_MicDevice || id == kObjectID_FeedDevice;
}

static bool is_stream_object(AudioObjectID id) {
    return id == kObjectID_MicStream || id == kObjectID_FeedStream;
}

static bool scope_matches_stream(AudioObjectID dev_id, AudioObjectPropertyScope scope) {
    if (dev_id == kObjectID_MicDevice) {
        return scope == kAudioObjectPropertyScopeInput;
    }
    if (dev_id == kObjectID_FeedDevice) {
        return scope == kAudioObjectPropertyScopeOutput;
    }
    return false;
}

static OSStatus write_u32(UInt32 val, UInt32 in_data_size, UInt32 *out_data_size, void *out_data) {
    if (in_data_size < sizeof(UInt32)) {
        return kAudioHardwareBadPropertySizeError;
    }
    *((UInt32 *)out_data) = val;
    *out_data_size = sizeof(UInt32);
    return kAudioHardwareNoError;
}

static OSStatus write_f64(Float64 val, UInt32 in_data_size, UInt32 *out_data_size, void *out_data) {
    if (in_data_size < sizeof(Float64)) {
        return kAudioHardwareBadPropertySizeError;
    }
    *((Float64 *)out_data) = val;
    *out_data_size = sizeof(Float64);
    return kAudioHardwareNoError;
}

static OSStatus write_cfstring(
    CFStringRef val,
    UInt32 in_data_size,
    UInt32 *out_data_size,
    void *out_data) {
    if (in_data_size < sizeof(CFStringRef)) {
        return kAudioHardwareBadPropertySizeError;
    }
    CFRetain(val);
    *((CFStringRef *)out_data) = val;
    *out_data_size = sizeof(CFStringRef);
    return kAudioHardwareNoError;
}

static const AudioServerPlugInCustomPropertyInfo kFeedCustomProperties[] = {
    {
        kPluggedInPropertyClearRing,
        kAudioServerPlugInCustomPropertyDataTypeCFPropertyList,
        kAudioServerPlugInCustomPropertyDataTypeNone,
    },
};

/* --- IUnknown --- */

static HRESULT STDMETHODCALLTYPE pi_query_interface(
    void *in_driver,
    REFIID in_uuid,
    LPVOID *out_interface) {
    if (!in_driver || !out_interface) {
        return E_POINTER;
    }
    CFUUIDRef requested = CFUUIDCreateFromUUIDBytes(NULL, in_uuid);
    if (!requested) {
        *out_interface = NULL;
        return E_NOINTERFACE;
    }
    const bool matches = CFEqual(requested, IUnknownUUID) ||
                         CFEqual(requested, kAudioServerPlugInDriverInterfaceUUID);
    CFRelease(requested);
    if (matches) {
        atomic_fetch_add_explicit(&g_ref_count, 1U, memory_order_relaxed);
        *out_interface = in_driver;
        return S_OK;
    }
    *out_interface = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE pi_add_ref(void *in_driver) {
    (void)in_driver;
    return atomic_fetch_add_explicit(&g_ref_count, 1U, memory_order_relaxed) + 1U;
}

static ULONG STDMETHODCALLTYPE pi_release(void *in_driver) {
    (void)in_driver;
    UInt32 prev = atomic_load_explicit(&g_ref_count, memory_order_relaxed);
    while (prev > 0U) {
        if (atomic_compare_exchange_weak_explicit(
                &g_ref_count, &prev, prev - 1U, memory_order_acq_rel, memory_order_relaxed)) {
            return prev - 1U;
        }
    }
    return 0U;
}

/* --- Basic lifecycle --- */

static OSStatus STDMETHODCALLTYPE pi_initialize(
    AudioServerPlugInDriverRef in_driver,
    AudioServerPlugInHostRef in_host) {
    (void)in_driver;
    pthread_once(&g_init_once, init_globals_once);
    pthread_mutex_lock(&g_state_mutex);
    g_host = in_host;
    pthread_mutex_unlock(&g_state_mutex);
    return kAudioHardwareNoError;
}

static OSStatus STDMETHODCALLTYPE pi_create_device(
    AudioServerPlugInDriverRef in_driver,
    CFDictionaryRef in_description,
    const AudioServerPlugInClientInfo *in_client_info,
    AudioObjectID *out_device_object_id) {
    (void)in_driver;
    (void)in_description;
    (void)in_client_info;
    (void)out_device_object_id;
    return kAudioHardwareUnsupportedOperationError;
}

static OSStatus STDMETHODCALLTYPE pi_destroy_device(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id) {
    (void)in_driver;
    (void)in_device_object_id;
    return kAudioHardwareUnsupportedOperationError;
}

static OSStatus STDMETHODCALLTYPE pi_add_device_client(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    const AudioServerPlugInClientInfo *in_client_info) {
    (void)in_driver;
    (void)in_client_info;
    return is_device_object(in_device_object_id) ? kAudioHardwareNoError
                                                 : kAudioHardwareBadObjectError;
}

static OSStatus STDMETHODCALLTYPE pi_remove_device_client(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    const AudioServerPlugInClientInfo *in_client_info) {
    (void)in_driver;
    (void)in_client_info;
    return is_device_object(in_device_object_id) ? kAudioHardwareNoError
                                                 : kAudioHardwareBadObjectError;
}

static OSStatus STDMETHODCALLTYPE pi_perform_device_configuration_change(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt64 in_change_action,
    void *in_change_info) {
    (void)in_driver;
    (void)in_device_object_id;
    (void)in_change_action;
    (void)in_change_info;
    return kAudioHardwareNoError;
}

static OSStatus STDMETHODCALLTYPE pi_abort_device_configuration_change(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt64 in_change_action,
    void *in_change_info) {
    (void)in_driver;
    (void)in_device_object_id;
    (void)in_change_action;
    (void)in_change_info;
    return kAudioHardwareNoError;
}

/* --- Property operations --- */

static Boolean STDMETHODCALLTYPE pi_has_property(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_object_id,
    pid_t in_client_process_id,
    const AudioObjectPropertyAddress *in_address) {
    (void)in_driver;
    (void)in_client_process_id;
    if (!in_address) {
        return false;
    }

    const AudioObjectPropertySelector sel = in_address->mSelector;
    const AudioObjectPropertyScope scope = in_address->mScope;

    if (in_object_id == kObjectID_PlugIn) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
            case kAudioObjectPropertyClass:
            case kAudioObjectPropertyOwner:
            case kAudioObjectPropertyManufacturer:
            case kAudioObjectPropertyOwnedObjects:
            case kAudioPlugInPropertyDeviceList:
            case kAudioPlugInPropertyTranslateUIDToDevice:
            case kAudioPlugInPropertyResourceBundle:
                return true;
            default:
                return false;
        }
    }

    if (is_device_object(in_object_id)) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
            case kAudioObjectPropertyClass:
            case kAudioObjectPropertyOwner:
            case kAudioObjectPropertyName:
            case kAudioObjectPropertyManufacturer:
            case kAudioObjectPropertyOwnedObjects:
            case kAudioObjectPropertyControlList:
            case kAudioDevicePropertyDeviceUID:
            case kAudioDevicePropertyModelUID:
            case kAudioDevicePropertyTransportType:
            case kAudioDevicePropertyRelatedDevices:
            case kAudioDevicePropertyClockDomain:
            case kAudioDevicePropertyDeviceIsAlive:
            case kAudioDevicePropertyDeviceIsRunning:
            case kAudioDevicePropertyDeviceCanBeDefaultDevice:
            case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
            case kAudioDevicePropertyLatency:
            case kAudioDevicePropertyStreams:
            case kPluggedInStreamConfigurationSelector:
            case kAudioDevicePropertySafetyOffset:
            case kAudioDevicePropertyNominalSampleRate:
            case kAudioDevicePropertyAvailableNominalSampleRates:
            case kAudioDevicePropertyIsHidden:
            case kAudioDevicePropertyZeroTimeStampPeriod:
            case kAudioDevicePropertyClockAlgorithm:
            case kAudioDevicePropertyClockIsStable:
                return true;
            case kAudioDevicePropertyPreferredChannelsForStereo:
                return scope_matches_stream(in_object_id, scope);
            case kAudioObjectPropertyCustomPropertyInfoList:
            case kPluggedInPropertyClearRing:
                return in_object_id == kObjectID_FeedDevice;
            default:
                return false;
        }
    }

    if (is_stream_object(in_object_id)) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
            case kAudioObjectPropertyClass:
            case kAudioObjectPropertyOwner:
            case kAudioObjectPropertyOwnedObjects:
            case kAudioStreamPropertyIsActive:
            case kAudioStreamPropertyDirection:
            case kAudioStreamPropertyTerminalType:
            case kAudioStreamPropertyStartingChannel:
            case kAudioStreamPropertyLatency:
            case kAudioStreamPropertyVirtualFormat:
            case kAudioStreamPropertyPhysicalFormat:
            case kAudioStreamPropertyAvailableVirtualFormats:
            case kAudioStreamPropertyAvailablePhysicalFormats:
                return true;
            default:
                return false;
        }
    }

    return false;
}

static OSStatus STDMETHODCALLTYPE pi_is_property_settable(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_object_id,
    pid_t in_client_process_id,
    const AudioObjectPropertyAddress *in_address,
    Boolean *out_is_settable) {
    (void)in_driver;
    (void)in_client_process_id;
    if (!in_address || !out_is_settable) {
        return kAudioHardwareIllegalOperationError;
    }
    *out_is_settable = false;
    if (in_object_id == kObjectID_FeedDevice &&
        in_address->mSelector == kPluggedInPropertyClearRing) {
        *out_is_settable = true;
        return kAudioHardwareNoError;
    }
    if (is_device_object(in_object_id) &&
        in_address->mSelector == kAudioDevicePropertyNominalSampleRate) {
        *out_is_settable = true;
        return kAudioHardwareNoError;
    }
    return kAudioHardwareNoError;
}

static OSStatus STDMETHODCALLTYPE pi_get_property_data_size(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_object_id,
    pid_t in_client_process_id,
    const AudioObjectPropertyAddress *in_address,
    UInt32 in_qualifier_data_size,
    const void *in_qualifier_data,
    UInt32 *out_data_size) {
    (void)in_driver;
    (void)in_client_process_id;
    (void)in_qualifier_data_size;
    (void)in_qualifier_data;
    if (!in_address || !out_data_size) {
        return kAudioHardwareIllegalOperationError;
    }

    const AudioObjectPropertySelector sel = in_address->mSelector;
    const AudioObjectPropertyScope scope = in_address->mScope;

    if (in_object_id == kObjectID_PlugIn) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
            case kAudioObjectPropertyClass:
            case kAudioObjectPropertyOwner:
            case kAudioPlugInPropertyTranslateUIDToDevice:
                *out_data_size = sizeof(UInt32);
                return kAudioHardwareNoError;
            case kAudioObjectPropertyManufacturer:
            case kAudioPlugInPropertyResourceBundle:
                *out_data_size = sizeof(CFStringRef);
                return kAudioHardwareNoError;
            case kAudioObjectPropertyOwnedObjects:
            case kAudioPlugInPropertyDeviceList:
                *out_data_size = 2U * sizeof(AudioObjectID);
                return kAudioHardwareNoError;
            default:
                return kAudioHardwareUnknownPropertyError;
        }
    }

    if (is_device_object(in_object_id)) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
            case kAudioObjectPropertyClass:
            case kAudioObjectPropertyOwner:
            case kAudioDevicePropertyTransportType:
            case kAudioDevicePropertyRelatedDevices:
            case kAudioDevicePropertyClockDomain:
            case kAudioDevicePropertyDeviceIsAlive:
            case kAudioDevicePropertyDeviceIsRunning:
            case kAudioDevicePropertyDeviceCanBeDefaultDevice:
            case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
            case kAudioDevicePropertyLatency:
            case kAudioDevicePropertySafetyOffset:
            case kAudioDevicePropertyIsHidden:
            case kAudioDevicePropertyZeroTimeStampPeriod:
            case kAudioDevicePropertyClockAlgorithm:
            case kAudioDevicePropertyClockIsStable:
                *out_data_size = sizeof(UInt32);
                return kAudioHardwareNoError;
            case kAudioObjectPropertyName:
            case kAudioObjectPropertyManufacturer:
            case kAudioDevicePropertyDeviceUID:
            case kAudioDevicePropertyModelUID:
                *out_data_size = sizeof(CFStringRef);
                return kAudioHardwareNoError;
            case kAudioObjectPropertyOwnedObjects:
                *out_data_size = (scope == kAudioObjectPropertyScopeGlobal ||
                                  scope_matches_stream(in_object_id, scope))
                                     ? sizeof(AudioObjectID)
                                     : 0U;
                return kAudioHardwareNoError;
            case kAudioObjectPropertyControlList:
                *out_data_size = 0U;
                return kAudioHardwareNoError;
            case kAudioDevicePropertyStreams:
                *out_data_size = (scope == kAudioObjectPropertyScopeGlobal ||
                                  scope_matches_stream(in_object_id, scope))
                                     ? sizeof(AudioObjectID)
                                     : 0U;
                return kAudioHardwareNoError;
            case kPluggedInStreamConfigurationSelector:
                *out_data_size = (UInt32)offsetof(AudioBufferList, mBuffers) +
                                 (scope_matches_stream(in_object_id, scope)
                                      ? (UInt32)sizeof(AudioBuffer)
                                      : 0U);
                return kAudioHardwareNoError;
            case kAudioDevicePropertyNominalSampleRate:
                *out_data_size = sizeof(Float64);
                return kAudioHardwareNoError;
            case kAudioDevicePropertyAvailableNominalSampleRates:
                *out_data_size = sizeof(AudioValueRange);
                return kAudioHardwareNoError;
            case kAudioDevicePropertyPreferredChannelsForStereo:
                if (!scope_matches_stream(in_object_id, scope)) {
                    return kAudioHardwareUnknownPropertyError;
                }
                *out_data_size = 2U * sizeof(UInt32);
                return kAudioHardwareNoError;
            case kAudioObjectPropertyCustomPropertyInfoList:
                if (in_object_id != kObjectID_FeedDevice) {
                    return kAudioHardwareUnknownPropertyError;
                }
                *out_data_size = sizeof(kFeedCustomProperties);
                return kAudioHardwareNoError;
            case kPluggedInPropertyClearRing:
                if (in_object_id != kObjectID_FeedDevice) {
                    return kAudioHardwareUnknownPropertyError;
                }
                *out_data_size = sizeof(CFPropertyListRef);
                return kAudioHardwareNoError;
            default:
                return kAudioHardwareUnknownPropertyError;
        }
    }

    if (is_stream_object(in_object_id)) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
            case kAudioObjectPropertyClass:
            case kAudioObjectPropertyOwner:
            case kAudioStreamPropertyIsActive:
            case kAudioStreamPropertyDirection:
            case kAudioStreamPropertyTerminalType:
            case kAudioStreamPropertyStartingChannel:
            case kAudioStreamPropertyLatency:
                *out_data_size = sizeof(UInt32);
                return kAudioHardwareNoError;
            case kAudioObjectPropertyOwnedObjects:
                *out_data_size = 0U;
                return kAudioHardwareNoError;
            case kAudioStreamPropertyVirtualFormat:
            case kAudioStreamPropertyPhysicalFormat:
                *out_data_size = sizeof(AudioStreamBasicDescription);
                return kAudioHardwareNoError;
            case kAudioStreamPropertyAvailableVirtualFormats:
            case kAudioStreamPropertyAvailablePhysicalFormats:
                *out_data_size = sizeof(AudioStreamRangedDescription);
                return kAudioHardwareNoError;
            default:
                return kAudioHardwareUnknownPropertyError;
        }
    }

    return kAudioHardwareBadObjectError;
}

static OSStatus STDMETHODCALLTYPE pi_get_property_data(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_object_id,
    pid_t in_client_process_id,
    const AudioObjectPropertyAddress *in_address,
    UInt32 in_qualifier_data_size,
    const void *in_qualifier_data,
    UInt32 in_data_size,
    UInt32 *out_data_size,
    void *out_data) {
    (void)in_driver;
    (void)in_client_process_id;
    if (!in_address || !out_data_size || !out_data) {
        return kAudioHardwareIllegalOperationError;
    }

    const AudioObjectPropertySelector sel = in_address->mSelector;
    const AudioObjectPropertyScope scope = in_address->mScope;

    if (in_object_id == kObjectID_PlugIn) {
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
                return write_u32(kAudioObjectClassID, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyClass:
                return write_u32(kAudioPlugInClassID, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyOwner:
                return write_u32(kAudioObjectUnknown, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyManufacturer:
                return write_cfstring(kPluggedInManufacturer, in_data_size, out_data_size, out_data);
            case kAudioPlugInPropertyResourceBundle:
                return write_cfstring(CFSTR(""), in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyOwnedObjects:
            case kAudioPlugInPropertyDeviceList: {
                const UInt32 needed = 2U * sizeof(AudioObjectID);
                if (in_data_size < needed) {
                    return kAudioHardwareBadPropertySizeError;
                }
                AudioObjectID *ids = (AudioObjectID *)out_data;
                ids[0] = kObjectID_MicDevice;
                ids[1] = kObjectID_FeedDevice;
                *out_data_size = needed;
                return kAudioHardwareNoError;
            }
            case kAudioPlugInPropertyTranslateUIDToDevice: {
                if (in_qualifier_data_size != sizeof(CFStringRef) || !in_qualifier_data) {
                    return kAudioHardwareBadPropertySizeError;
                }
                CFStringRef uid = *((const CFStringRef *)in_qualifier_data);
                AudioObjectID dev = kAudioObjectUnknown;
                if (uid && CFEqual(uid, kPluggedInMicUID)) {
                    dev = kObjectID_MicDevice;
                } else if (uid && CFEqual(uid, kPluggedInFeedUID)) {
                    dev = kObjectID_FeedDevice;
                }
                return write_u32(dev, in_data_size, out_data_size, out_data);
            }
            default:
                return kAudioHardwareUnknownPropertyError;
        }
    }

    if (is_device_object(in_object_id)) {
        const bool is_mic = (in_object_id == kObjectID_MicDevice);
        const AudioObjectID stream_id = is_mic ? kObjectID_MicStream : kObjectID_FeedStream;
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
                return write_u32(kAudioObjectClassID, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyClass:
                return write_u32(kAudioDeviceClassID, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyOwner:
                return write_u32(kObjectID_PlugIn, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyName:
                return write_cfstring(
                    is_mic ? kPluggedInMicName : kPluggedInFeedName,
                    in_data_size,
                    out_data_size,
                    out_data);
            case kAudioObjectPropertyManufacturer:
                return write_cfstring(kPluggedInManufacturer, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyDeviceUID:
                return write_cfstring(
                    is_mic ? kPluggedInMicUID : kPluggedInFeedUID,
                    in_data_size,
                    out_data_size,
                    out_data);
            case kAudioDevicePropertyModelUID:
                return write_cfstring(
                    is_mic ? kPluggedInMicModelUID : kPluggedInFeedModelUID,
                    in_data_size,
                    out_data_size,
                    out_data);
            case kAudioDevicePropertyTransportType:
                return write_u32(
                    kAudioDeviceTransportTypeVirtual, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyRelatedDevices:
                return write_u32(in_object_id, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyClockDomain:
                return write_u32(kPluggedInClockDomain, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyDeviceIsAlive:
                return write_u32(1U, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyDeviceIsRunning: {
                const bool running = atomic_load_explicit(
                    is_mic ? &g_mic_is_running : &g_feed_is_running, memory_order_acquire);
                return write_u32(running ? 1U : 0U, in_data_size, out_data_size, out_data);
            }
            case kAudioDevicePropertyDeviceCanBeDefaultDevice:
            case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice: {
                const UInt32 can_default =
                    (is_mic && scope == kAudioObjectPropertyScopeInput) ? 1U : 0U;
                return write_u32(can_default, in_data_size, out_data_size, out_data);
            }
            case kAudioDevicePropertyLatency:
                return write_u32(0U, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertySafetyOffset:
                return write_u32(
                    kPluggedInSafetyOffsetFrames, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyIsHidden:
                return write_u32(is_mic ? 0U : 1U, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyZeroTimeStampPeriod:
                return write_u32(
                    kPluggedInZeroTimeStampPeriod, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyClockAlgorithm:
                return write_u32(
                    kAudioDeviceClockAlgorithmRaw, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyClockIsStable:
                return write_u32(1U, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyControlList:
                *out_data_size = 0U;
                return kAudioHardwareNoError;
            case kAudioObjectPropertyOwnedObjects:
            case kAudioDevicePropertyStreams:
                if (scope == kAudioObjectPropertyScopeGlobal ||
                    scope_matches_stream(in_object_id, scope)) {
                    return write_u32(stream_id, in_data_size, out_data_size, out_data);
                }
                *out_data_size = 0U;
                return kAudioHardwareNoError;
            case kPluggedInStreamConfigurationSelector: {
                const bool has_stream = scope_matches_stream(in_object_id, scope);
                const UInt32 needed = (UInt32)offsetof(AudioBufferList, mBuffers) +
                                      (has_stream ? (UInt32)sizeof(AudioBuffer) : 0U);
                if (in_data_size < needed) {
                    return kAudioHardwareBadPropertySizeError;
                }
                AudioBufferList *list = (AudioBufferList *)out_data;
                list->mNumberBuffers = has_stream ? 1U : 0U;
                if (has_stream) {
                    list->mBuffers[0].mNumberChannels = kPluggedInChannels;
                    list->mBuffers[0].mDataByteSize = 0U;
                    list->mBuffers[0].mData = NULL;
                }
                *out_data_size = needed;
                return kAudioHardwareNoError;
            }
            case kAudioDevicePropertyNominalSampleRate:
                return write_f64(kPluggedInSampleRate, in_data_size, out_data_size, out_data);
            case kAudioDevicePropertyAvailableNominalSampleRates: {
                if (in_data_size < sizeof(AudioValueRange)) {
                    return kAudioHardwareBadPropertySizeError;
                }
                AudioValueRange *range = (AudioValueRange *)out_data;
                range->mMinimum = kPluggedInSampleRate;
                range->mMaximum = kPluggedInSampleRate;
                *out_data_size = sizeof(AudioValueRange);
                return kAudioHardwareNoError;
            }
            case kAudioDevicePropertyPreferredChannelsForStereo: {
                if (!scope_matches_stream(in_object_id, scope)) {
                    return kAudioHardwareUnknownPropertyError;
                }
                const UInt32 needed = 2U * sizeof(UInt32);
                if (in_data_size < needed) {
                    return kAudioHardwareBadPropertySizeError;
                }
                UInt32 *ch = (UInt32 *)out_data;
                ch[0] = 1U;
                ch[1] = 1U;
                *out_data_size = needed;
                return kAudioHardwareNoError;
            }
            case kAudioObjectPropertyCustomPropertyInfoList:
                if (in_object_id != kObjectID_FeedDevice) {
                    return kAudioHardwareUnknownPropertyError;
                }
                if (in_data_size < sizeof(kFeedCustomProperties)) {
                    return kAudioHardwareBadPropertySizeError;
                }
                memcpy(out_data, kFeedCustomProperties, sizeof(kFeedCustomProperties));
                *out_data_size = sizeof(kFeedCustomProperties);
                return kAudioHardwareNoError;
            case kPluggedInPropertyClearRing: {
                if (in_object_id != kObjectID_FeedDevice) {
                    return kAudioHardwareUnknownPropertyError;
                }
                if (in_data_size < sizeof(CFPropertyListRef)) {
                    return kAudioHardwareBadPropertySizeError;
                }
                UInt32 val = 1U;
                CFNumberRef num = CFNumberCreate(NULL, kCFNumberSInt32Type, &val);
                if (!num) {
                    return kAudioHardwareUnspecifiedError;
                }
                *((CFPropertyListRef *)out_data) = num;
                *out_data_size = sizeof(CFPropertyListRef);
                return kAudioHardwareNoError;
            }
            default:
                return kAudioHardwareUnknownPropertyError;
        }
    }

    if (is_stream_object(in_object_id)) {
        const bool is_mic_stream = (in_object_id == kObjectID_MicStream);
        switch (sel) {
            case kAudioObjectPropertyBaseClass:
                return write_u32(kAudioObjectClassID, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyClass:
                return write_u32(kAudioStreamClassID, in_data_size, out_data_size, out_data);
            case kAudioObjectPropertyOwner:
                return write_u32(
                    is_mic_stream ? kObjectID_MicDevice : kObjectID_FeedDevice,
                    in_data_size,
                    out_data_size,
                    out_data);
            case kAudioObjectPropertyOwnedObjects:
                *out_data_size = 0U;
                return kAudioHardwareNoError;
            case kAudioStreamPropertyIsActive:
                return write_u32(1U, in_data_size, out_data_size, out_data);
            case kAudioStreamPropertyDirection:
                return write_u32(is_mic_stream ? 1U : 0U, in_data_size, out_data_size, out_data);
            case kAudioStreamPropertyTerminalType:
                return write_u32(
                    is_mic_stream ? kAudioStreamTerminalTypeMicrophone
                                  : kAudioStreamTerminalTypeLine,
                    in_data_size,
                    out_data_size,
                    out_data);
            case kAudioStreamPropertyStartingChannel:
                return write_u32(1U, in_data_size, out_data_size, out_data);
            case kAudioStreamPropertyLatency:
                return write_u32(0U, in_data_size, out_data_size, out_data);
            case kAudioStreamPropertyVirtualFormat:
            case kAudioStreamPropertyPhysicalFormat: {
                if (in_data_size < sizeof(AudioStreamBasicDescription)) {
                    return kAudioHardwareBadPropertySizeError;
                }
                *((AudioStreamBasicDescription *)out_data) = make_mono_f32_format();
                *out_data_size = sizeof(AudioStreamBasicDescription);
                return kAudioHardwareNoError;
            }
            case kAudioStreamPropertyAvailableVirtualFormats:
            case kAudioStreamPropertyAvailablePhysicalFormats: {
                if (in_data_size < sizeof(AudioStreamRangedDescription)) {
                    return kAudioHardwareBadPropertySizeError;
                }
                AudioStreamRangedDescription *desc = (AudioStreamRangedDescription *)out_data;
                desc->mFormat = make_mono_f32_format();
                desc->mSampleRateRange.mMinimum = kPluggedInSampleRate;
                desc->mSampleRateRange.mMaximum = kPluggedInSampleRate;
                *out_data_size = sizeof(AudioStreamRangedDescription);
                return kAudioHardwareNoError;
            }
            default:
                return kAudioHardwareUnknownPropertyError;
        }
    }

    return kAudioHardwareBadObjectError;
}

static OSStatus STDMETHODCALLTYPE pi_set_property_data(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_object_id,
    pid_t in_client_process_id,
    const AudioObjectPropertyAddress *in_address,
    UInt32 in_qualifier_data_size,
    const void *in_qualifier_data,
    UInt32 in_data_size,
    const void *in_data) {
    (void)in_driver;
    (void)in_client_process_id;
    (void)in_qualifier_data_size;
    (void)in_qualifier_data;
    if (!in_address || !in_data) {
        return kAudioHardwareIllegalOperationError;
    }

    if (in_object_id == kObjectID_FeedDevice &&
        in_address->mSelector == kPluggedInPropertyClearRing) {
        if (in_data_size != sizeof(CFPropertyListRef) && in_data_size != sizeof(UInt32)) {
            return kAudioHardwareBadPropertySizeError;
        }
        plugged_in_hal_ring_clear(&g_ring);
        return kAudioHardwareNoError;
    }

    if (is_device_object(in_object_id) &&
        in_address->mSelector == kAudioDevicePropertyNominalSampleRate) {
        if (in_data_size != sizeof(Float64)) {
            return kAudioHardwareBadPropertySizeError;
        }
        const Float64 requested = *((const Float64 *)in_data);
        if (requested != kPluggedInSampleRate) {
            return kAudioDeviceUnsupportedFormatError;
        }
        return kAudioHardwareNoError;
    }

    return kAudioHardwareUnsupportedOperationError;
}

/* --- IO operations --- */

static OSStatus STDMETHODCALLTYPE pi_start_io(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt32 in_client_id) {
    (void)in_driver;
    (void)in_client_id;
    if (!is_device_object(in_device_object_id)) {
        return kAudioHardwareBadObjectError;
    }
    pthread_mutex_lock(&g_state_mutex);
    const bool was_idle = (g_mic_io_clients == 0U && g_feed_io_clients == 0U);
    if (in_device_object_id == kObjectID_MicDevice) {
        if (g_mic_io_clients == 0U) {
            plugged_in_hal_ring_clear(&g_ring);
        }
        g_mic_io_clients += 1U;
        atomic_store_explicit(&g_mic_is_running, true, memory_order_release);
    } else {
        g_feed_io_clients += 1U;
        atomic_store_explicit(&g_feed_is_running, true, memory_order_release);
    }
    if (was_idle) {
        atomic_store_explicit(&g_anchor_host_time, mach_absolute_time(), memory_order_release);
        atomic_fetch_add_explicit(&g_clock_seed, 1ULL, memory_order_release);
    }
    pthread_mutex_unlock(&g_state_mutex);
    return kAudioHardwareNoError;
}

static OSStatus STDMETHODCALLTYPE pi_stop_io(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt32 in_client_id) {
    (void)in_driver;
    (void)in_client_id;
    if (!is_device_object(in_device_object_id)) {
        return kAudioHardwareBadObjectError;
    }
    pthread_mutex_lock(&g_state_mutex);
    if (in_device_object_id == kObjectID_MicDevice) {
        if (g_mic_io_clients > 0U) {
            g_mic_io_clients -= 1U;
        }
        atomic_store_explicit(&g_mic_is_running, g_mic_io_clients > 0U, memory_order_release);
    } else {
        if (g_feed_io_clients > 0U) {
            g_feed_io_clients -= 1U;
        }
        if (g_feed_io_clients == 0U) {
            plugged_in_hal_ring_clear(&g_ring);
        }
        atomic_store_explicit(&g_feed_is_running, g_feed_io_clients > 0U, memory_order_release);
    }
    pthread_mutex_unlock(&g_state_mutex);
    return kAudioHardwareNoError;
}

/* Lock-free, alloc-free monotonic sample clock shared by both devices. */
static OSStatus STDMETHODCALLTYPE pi_get_zero_time_stamp(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt32 in_client_id,
    Float64 *out_sample_time,
    UInt64 *out_host_time,
    UInt64 *out_seed) {
    (void)in_driver;
    (void)in_client_id;
    if (!is_device_object(in_device_object_id)) {
        return kAudioHardwareBadObjectError;
    }
    if (!out_sample_time || !out_host_time || !out_seed) {
        return kAudioHardwareIllegalOperationError;
    }

    const uint64_t seed = atomic_load_explicit(&g_clock_seed, memory_order_acquire);
    const uint64_t anchor = atomic_load_explicit(&g_anchor_host_time, memory_order_acquire);
    const uint64_t now = mach_absolute_time();
    const double host_ticks_per_period = g_host_ticks_per_frame * (double)kPluggedInZeroTimeStampPeriod;
    const uint64_t elapsed = (now >= anchor) ? (now - anchor) : 0ULL;
    const uint64_t cycle = (host_ticks_per_period > 0.0)
                               ? (uint64_t)((double)elapsed / host_ticks_per_period)
                               : 0ULL;

    *out_sample_time = (Float64)(cycle * (uint64_t)kPluggedInZeroTimeStampPeriod);
    *out_host_time = anchor + (uint64_t)((double)cycle * host_ticks_per_period);
    *out_seed = seed;
    return kAudioHardwareNoError;
}

static OSStatus STDMETHODCALLTYPE pi_will_do_io_operation(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt32 in_client_id,
    UInt32 in_operation_id,
    Boolean *out_will_do,
    Boolean *out_will_do_in_place) {
    (void)in_driver;
    (void)in_client_id;
    if (!out_will_do || !out_will_do_in_place) {
        return kAudioHardwareIllegalOperationError;
    }
    *out_will_do = false;
    *out_will_do_in_place = true;
    if (in_device_object_id == kObjectID_MicDevice &&
        in_operation_id == kAudioServerPlugInIOOperationReadInput) {
        *out_will_do = true;
        return kAudioHardwareNoError;
    }
    if (in_device_object_id == kObjectID_FeedDevice &&
        in_operation_id == kAudioServerPlugInIOOperationWriteMix) {
        *out_will_do = true;
        return kAudioHardwareNoError;
    }
    return is_device_object(in_device_object_id) ? kAudioHardwareNoError
                                                 : kAudioHardwareBadObjectError;
}

static OSStatus STDMETHODCALLTYPE pi_begin_io_operation(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt32 in_client_id,
    UInt32 in_operation_id,
    UInt32 in_io_buffer_frame_size,
    const AudioServerPlugInIOCycleInfo *in_io_cycle_info) {
    (void)in_driver;
    (void)in_device_object_id;
    (void)in_client_id;
    (void)in_operation_id;
    (void)in_io_buffer_frame_size;
    (void)in_io_cycle_info;
    return kAudioHardwareNoError;
}

/* Real-time path: zero allocations, zero locks, zero logging. */
static OSStatus STDMETHODCALLTYPE pi_do_io_operation(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    AudioObjectID in_stream_object_id,
    UInt32 in_client_id,
    UInt32 in_operation_id,
    UInt32 in_io_buffer_frame_size,
    const AudioServerPlugInIOCycleInfo *in_io_cycle_info,
    void *io_main_buffer,
    void *io_secondary_buffer) {
    (void)in_driver;
    (void)in_client_id;
    (void)in_io_cycle_info;
    (void)io_secondary_buffer;
    if (!io_main_buffer || in_io_buffer_frame_size == 0U) {
        return kAudioHardwareNoError;
    }

    const uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    if (in_device_object_id == kObjectID_FeedDevice &&
        in_stream_object_id == kObjectID_FeedStream &&
        in_operation_id == kAudioServerPlugInIOOperationWriteMix) {
        plugged_in_hal_ring_write(
            &g_ring, (const float *)io_main_buffer, in_io_buffer_frame_size, now_ns);
        return kAudioHardwareNoError;
    }
    if (in_device_object_id == kObjectID_MicDevice &&
        in_stream_object_id == kObjectID_MicStream &&
        in_operation_id == kAudioServerPlugInIOOperationReadInput) {
        plugged_in_hal_ring_read(
            &g_ring, (float *)io_main_buffer, in_io_buffer_frame_size, now_ns);
        return kAudioHardwareNoError;
    }
    return kAudioHardwareNoError;
}

static OSStatus STDMETHODCALLTYPE pi_end_io_operation(
    AudioServerPlugInDriverRef in_driver,
    AudioObjectID in_device_object_id,
    UInt32 in_client_id,
    UInt32 in_operation_id,
    UInt32 in_io_buffer_frame_size,
    const AudioServerPlugInIOCycleInfo *in_io_cycle_info) {
    (void)in_driver;
    (void)in_device_object_id;
    (void)in_client_id;
    (void)in_operation_id;
    (void)in_io_buffer_frame_size;
    (void)in_io_cycle_info;
    return kAudioHardwareNoError;
}

static AudioServerPlugInDriverInterface g_driver_interface = {
    NULL,
    pi_query_interface,
    pi_add_ref,
    pi_release,
    pi_initialize,
    pi_create_device,
    pi_destroy_device,
    pi_add_device_client,
    pi_remove_device_client,
    pi_perform_device_configuration_change,
    pi_abort_device_configuration_change,
    pi_has_property,
    pi_is_property_settable,
    pi_get_property_data_size,
    pi_get_property_data,
    pi_set_property_data,
    pi_start_io,
    pi_stop_io,
    pi_get_zero_time_stamp,
    pi_will_do_io_operation,
    pi_begin_io_operation,
    pi_do_io_operation,
    pi_end_io_operation,
};

static AudioServerPlugInDriverInterface *g_driver_ref = &g_driver_interface;

__attribute__((visibility("default")))
void *PluggedInAudio_Create(CFAllocatorRef allocator, CFUUIDRef requestedTypeUUID) {
    (void)allocator;
    if (!requestedTypeUUID || !CFEqual(requestedTypeUUID, kAudioServerPlugInTypeUUID)) {
        return NULL;
    }
    pthread_once(&g_init_once, init_globals_once);
    atomic_fetch_add_explicit(&g_ref_count, 1U, memory_order_relaxed);
    return (void *)&g_driver_ref;
}
