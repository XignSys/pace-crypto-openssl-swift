// swift-tools-version: 6.2

import PackageDescription

/// Settings for every target: warnings fail the build, and every use of an unsafe construct is marked.
let strictSettings: [SwiftSetting] = [
    .treatAllWarnings(as: .error),
    .strictMemorySafety()
]

let package = Package(
    name: "pace-crypto-openssl-swift",
    platforms: [
        .iOS(.v15),
        .macOS(.v12)
    ],
    products: [
        .library(name: "PACECryptoOpenSSL", targets: ["PACECryptoOpenSSL"])
    ],
    dependencies: [
        .package(url: "https://github.com/XignSys/pace-crypto-swift.git", from: "1.0.0"),
        // For development only: SwiftLint's command plugin (`swift package plugin swiftlint`). No target uses it, so it
        // never runs in the build of an app.
        .package(url: "https://github.com/SimplyDanny/SwiftLintPlugins.git", from: "0.65.1")
    ],
    targets: [
        .binaryTarget(
            name: "PACECryptoOpenSSLCore",
            path: "framework/PACECryptoOpenSSLCore.xcframework.zip"
        ),
        .target(
            name: "PACECryptoOpenSSL",
            dependencies: [
                "PACECryptoOpenSSLCore",
                .product(name: "PACECrypto", package: "pace-crypto-swift")
            ],
            swiftSettings: strictSettings
        ),
        .testTarget(
            name: "PACECryptoOpenSSLTests",
            dependencies: [
                "PACECryptoOpenSSL",
                .product(name: "PACECrypto", package: "pace-crypto-swift"),
                .product(name: "PACECryptoConformance", package: "pace-crypto-swift")
            ],
            swiftSettings: strictSettings
        )
    ],
    swiftLanguageModes: [.v6]
)
