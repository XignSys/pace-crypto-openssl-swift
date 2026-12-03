# PACE crypto interface on OpenSSL

An implementation of the PACE crypto interface (`PACECrypto`) on OpenSSL 3.5 (`libcrypto`), for
Password Authenticated Connection Establishment (PACE) and PACE Secure Messaging (BSI TR-03110
Part 3; ICAO Doc 9303 Part 11).

**Status:** every primitive of the interface is implemented and passes its conformance checks. The
framework of this release is not signed; see "Signing and the App Store" below.

How an app or a library uses the package: [USAGE.md](USAGE.md).

## What it contains

- `PACECryptoOpenSSL`: the interface's primitives on OpenSSL, as a thin Swift layer with no
  cryptography of its own.
- `PACECryptoOpenSSLCore`: OpenSSL 3.5.9's `libcrypto`, built from the OpenSSL source archive into
  a dynamic XCFramework for iOS devices, the iOS simulator and macOS, arm64 only. The framework
  exports only the functions of `framework/functions.txt`, under the prefix `xs_pace_openssl_`, and
  hides OpenSSL's own symbols, so that another copy of OpenSSL or BoringSSL in the same app does not
  clash with it. It contains OpenSSL's code and no C code of this package.

The implementation passes the interface's conformance checks (`PACECryptoConformance`) on macOS and
in the iOS simulator.

## Requirements

- iOS 15 or macOS 12 or newer, on arm64: Macs with Apple silicon only. Builds for a generic iOS
  simulator destination need `ARCHS=arm64`, because the framework has no x86_64 slice.
- Swift 6.2 or newer (Xcode 26 or newer); the package uses the Swift 6 language mode.

## Adding the package

Add the package by its git URL, in Xcode (File > Add Package Dependencies) or in a `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/XignSys/pace-crypto-openssl-swift.git", from: "1.0.0")
],
targets: [
    .target(
        name: "MyTarget",
        dependencies: [.product(name: "PACECryptoOpenSSL", package: "pace-crypto-openssl-swift")]
    )
]
```

The package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). An app that uses
this package only through another package (for example a PACE library that depends on it) needs no
entry of its own: the Swift Package Manager resolves it.

## Signing and the App Store

- **Development and tests, on simulators and devices:** nothing to do. Xcode signs the embedded
  framework with the identity of the app, whether the framework in this repository is signed or
  not.
- **App Store (uploads to App Store Connect):** OpenSSL is on Apple's list of third-party SDKs
  that need a privacy manifest and, as a binary dependency, a signature; according to Apple, SDKs
  that repackage a listed SDK are included (see
  [Third-party SDK requirements][sdk-requirements]). The privacy manifest is inside the
  framework, and Xcode adds it to the privacy report of the app. The framework of this release is
  **not signed**. It contains OpenSSL's code under renamed symbols and its own framework name, and
  an upload with it has not been tried: an app that is published to the App Store may need a
  signed framework. In that case, build and sign it yourself as described in
  "Signing the framework" below, or use a later release that is signed.
  `framework/build-inputs.txt` records whether the committed framework is signed.

## Security notes

- Private keys stay inside OpenSSL and are cleared when they are released; secret values cross the
  interface only in its buffer type.
- Multiplications with secret scalars use OpenSSL's constant-time implementation. Point addition
  does not run in constant time: OpenSSL offers no constant-time addition.
- OpenSSL's secure heap is not initialised; OpenSSL clears secret values when it frees them.
- The implementation logs nothing.

## Building

```shell
scripts/check
```

`scripts/check` checks the formatting with `swift format` and the sources with SwiftLint, builds
and tests the package on macOS, then builds it for iOS and runs the tests in an iOS simulator.
`scripts/check macos` checks on macOS only. `swift format --in-place --recursive Package.swift
Sources Tests` formats the sources.

SwiftLint runs through its package plugin, so it needs no installation; the package lists
`SwiftLintPlugins` for this alone, and no target uses it. Its rules are in `.swiftlint.yml`.

### The OpenSSL framework

```shell
scripts/build-framework
scripts/verify-framework
```

The framework is rebuilt only when OpenSSL, the list of exported functions or the build itself
changes; everyone else uses the zip in `framework/`. The build needs a Mac with Apple silicon, Xcode
as the active developer directory, Perl, make, curl and GnuPG (`gpg`), and a network connection for
the OpenSSL source archive.

1. For a new OpenSSL version, set `openssl_version` and `archive_sha256` at the top of
   `scripts/build-framework`, and replace `LICENSE-OpenSSL.txt` with the licence file of that
   version. For another set of functions, edit `framework/functions.txt`.
2. Run `scripts/build-framework`. It downloads the OpenSSL source archive, checks its SHA-256
   against the pinned value and its PGP signature against the pinned key, compiles `libcrypto` for
   iOS devices, the iOS simulator and macOS, and writes two files into `framework/`: the zipped
   XCFramework and `build-inputs.txt`, which records what the zip was built from and its SHA-256.
   The unzipped XCFramework stays in `.build/framework/`.
3. Run `scripts/verify-framework`. It reports each check: the exports, the system functions the
   privacy manifest has to declare, the absence of build paths, the deployment targets, the licence
   file, and an application that links a second copy of OpenSSL.
   `scripts/verify-framework reproducible` also builds everything a second time and compares the
   binaries; this comparison is for an unsigned build.
4. Run `scripts/check`, which tests the package against the new zip.

Both scripts explain each of their steps in comments.

### Signing the framework

The build leaves the framework unsigned unless `CODESIGN_IDENTITY` is set. A signature may be
needed for apps that go to the App Store (see "Signing and the App Store" above); it tells the
developers of an app who distributes the framework, and Xcode reports when a later version is signed by
someone else or not at all (see [Verifying the origin of your XCFrameworks][xcframework-origin]).

1. Have the signing identity in the keychain of the Mac that builds: for a member of the Apple
   Developer Program an Apple Distribution certificate with its private key (see
   [Creating a multiplatform binary framework bundle][xcframework-signing]). List the identities
   with:

   ```shell
   security find-identity -v -p codesigning
   ```

2. Build with that identity; a part of the name that identifies it is enough:

   ```shell
   CODESIGN_IDENTITY="Apple Distribution: Example Organisation (ABCDE12345)" scripts/build-framework
   ```

   The script signs each of the three frameworks first and the XCFramework after them, with a
   secure timestamp, which needs a network connection. `CODESIGN_IDENTITY="-"` gives an ad hoc
   signature, for trying the build only.

3. Check the signatures of the XCFramework and of every framework in it, and who signed:

   ```shell
   cd .build/framework
   codesign --verify --strict PACECryptoOpenSSLCore.xcframework
   for framework in PACECryptoOpenSSLCore.xcframework/*/PACECryptoOpenSSLCore.framework; do
       codesign --verify --strict "$framework"
   done
   codesign --display --verbose=2 PACECryptoOpenSSLCore.xcframework
   ```

   Checking the XCFramework alone is not enough: it does not show whether each framework inside is
   signed.

4. Run `scripts/verify-framework` (without `reproducible`: a signature differs from build to build)
   and `scripts/check`.
5. Commit the zip and `build-inputs.txt`, whose line "Signature" names the identity.

Keep to one identity: a change shows as an error in the projects that use the framework until
their developers accept it. Do not revoke the certificate while a version signed with it is in
use, and sign and publish again before or when the certificate expires.

### Distributing the framework

The framework is distributed with this repository: the zip is committed, and `Package.swift`
refers to it by path. A version of the package therefore fixes the exact framework, and whoever
depends on the package gets it without a further download or checksum.

1. Build, verify and, if it is to be signed, sign the framework as described above.
2. Commit `framework/PACECryptoOpenSSLCore.xcframework.zip` and `framework/build-inputs.txt`
   together, with the change that made the rebuild necessary, and add the change to
   `CHANGELOG.md`.
3. Release a new version of the package; packages and apps that depend on it move to that version.

To check that a zip is the one its record describes, compare its SHA-256 with the last line of
`build-inputs.txt`:

```shell
shasum -a 256 framework/PACECryptoOpenSSLCore.xcframework.zip
```

The framework's privacy manifest declares file timestamps with the reason C617.1: OpenSSL's file
store contains a call to `stat`, which the framework cannot reach, because the functions that lead
to it are not exported.

## Licence

Apache License 2.0, see [LICENSE](LICENSE). OpenSSL is under the Apache License 2.0 as well, see
[LICENSE-OpenSSL.txt](LICENSE-OpenSSL.txt).

[sdk-requirements]: https://developer.apple.com/support/third-party-SDK-requirements/
[xcframework-origin]: https://developer.apple.com/documentation/xcode/verifying-the-origin-of-your-xcframeworks
[xcframework-signing]: https://developer.apple.com/documentation/xcode/creating-a-multi-platform-binary-framework-bundle
