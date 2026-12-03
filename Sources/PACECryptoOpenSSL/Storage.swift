import PACECrypto
import PACECryptoOpenSSLCore

/// A secret scalar in an OpenSSL `BIGNUM` that carries the constant-time flag, cleared when released.
@safe
final class OpenSSLScalar: PrivateScalarStorage {
    /// The number; owned by this object.
    let value: OpaquePointer

    /// Creates the storage.
    ///
    /// - Parameter value: The number, whose ownership passes to this object.
    init(takingOver value: OpaquePointer) {
        unsafe self.value = value
    }

    deinit {
        unsafe xs_pace_openssl_BN_clear_free(value)
    }
}

/// A point in an OpenSSL `EC_POINT`, cleared when released, because it may be secret.
@safe
final class OpenSSLPoint: PointStorage {
    /// The point; owned by this object.
    let value: OpaquePointer

    /// Creates the storage.
    ///
    /// - Parameter value: The point, whose ownership passes to this object.
    init(takingOver value: OpaquePointer) {
        unsafe self.value = value
    }

    deinit {
        unsafe xs_pace_openssl_EC_POINT_clear_free(value)
    }
}

/// An AES key in a buffer that is overwritten when it is released.
final class OpenSSLAESKey: AESKeyStorage {
    /// The bytes of the key.
    let bytes: SecretBytes

    /// Creates the storage.
    ///
    /// - Parameter bytes: The bytes of the key, which this object takes over.
    init(takingOver bytes: consuming SecretBytes) {
        self.bytes = bytes
    }
}
