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
        .executableTarget(
            name: "screenlink-vd-helper",
            path: "Sources"
        )
    ]
)
