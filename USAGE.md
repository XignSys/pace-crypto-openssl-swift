# Using the package

How an app or a library uses the package. Adding it as a dependency is in the [README](README.md).

## Creating a provider

```swift
import PACECrypto
import PACECryptoOpenSSL

let provider = try OpenSSLCryptoProvider()
let privateKey = try provider.randomScalar(on: .brainpoolP256r1)
let publicKey = try provider.multiply(provider.generator(of: .brainpoolP256r1), by: privateKey)
let encodedPublicKey = try provider.encode(publicKey)
```

One provider can be used from several tasks at the same time. Creating it loads every curve and
algorithm, so keep it instead of creating one per operation.

The provider is used through the PACE crypto interface. How to call its primitives, with an
example for every function, is in the [usage document of the interface][interface-usage].

The module `PACECryptoOpenSSLCore` is OpenSSL's C interface under prefixed names; it is
meant for this package, not for apps.

[interface-usage]: https://github.com/XignSys/pace-crypto-swift/blob/main/USAGE.md
