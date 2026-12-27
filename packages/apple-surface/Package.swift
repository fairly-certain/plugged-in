// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "PluggedInAppleSurface",
    platforms: [
        .iOS(.v26),
    ],
    products: [
        .library(
            name: "PluggedInAppleSurface",
            targets: ["PluggedInAppleSurface"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "PluggedInFFI",
            path: "PluggedInFFI.xcframework"
        ),
        .target(
            name: "PluggedInAppleSurface",
            dependencies: ["PluggedInFFI"],
            path: "Sources/PluggedInAppleSurface",
            linkerSettings: [
                .linkedFramework("AudioToolbox"),
                .linkedFramework("AVFAudio"),
                .linkedFramework("VideoToolbox"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("IOSurface"),
                .linkedFramework("Metal"),
                .linkedFramework("QuartzCore"),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("Network"),
                .linkedLibrary("resolv"),
            ]
        ),
        .testTarget(
            name: "PluggedInAppleSurfaceTests",
            dependencies: ["PluggedInAppleSurface"],
            path: "Tests/PluggedInAppleSurfaceTests"
        ),
    ],
    swiftLanguageModes: [.v5]
)
