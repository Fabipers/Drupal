// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "screenlink-vd-helper",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "screenlink-vd-helper", targets: ["screenlink-vd-helper"])
    ],
    targets: [
        .target(
            name: "CVirtualDisplay",
            path: "Sources/CVirtualDisplay",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("ApplicationServices"),
            ]
        ),
        .executableTarget(
            name: "screenlink-vd-helper",
            dependencies: ["CVirtualDisplay"],
            path: "Sources/ScreenLinkHelper",
            linkerSettings: [
                .linkedFramework("ScreenCaptureKit"),
                .linkedFramework("VideoToolbox"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("CoreGraphics"),
            ]
        )
    ]
)
