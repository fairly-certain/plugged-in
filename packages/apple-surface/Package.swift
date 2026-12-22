// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PluggedInAppleSurface",
    platforms: [
        .iOS(.v16),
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
    ]
)
