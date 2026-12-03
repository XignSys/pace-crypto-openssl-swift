import PACECrypto
import PACECryptoOpenSSLCore

/// A curve as OpenSSL loaded it.
@safe
struct LoadedCurve {
    /// The group; owned by ``LoadedAlgorithms``.
    let group: OpaquePointer

    /// The domain parameters, read from the group.
    let parameters: CurveParameters

    /// The bit length of the order `n`.
    let orderBitCount: Int32
}

/// The curves and algorithms of the provider, loaded once when it is created and only read afterwards.
///
/// The objects are shared between threads. OpenSSL allows that for operations that do not modify them (openssl-threads
/// manual page): the curve operations take the group as `const`, and fetched algorithms are only passed to contexts
/// that each operation creates for itself.
@safe
final class LoadedAlgorithms: @unchecked Sendable {
    /// The names of the AES algorithms for each key length in bytes.
    private static let aesNames: [Int: (cbc: String, ecb: String)] = [
        16: ("AES-128-CBC", "AES-128-ECB"),
        24: ("AES-192-CBC", "AES-192-ECB"),
        32: ("AES-256-CBC", "AES-256-ECB")
    ]

    /// OpenSSL's identifier of each curve of the interface.
    private static let identifiers: [Curve: Int32] = [
        .nistP192: NID_X9_62_prime192v1,
        .brainpoolP192r1: NID_brainpoolP192r1,
        .nistP224: NID_secp224r1,
        .brainpoolP224r1: NID_brainpoolP224r1,
        .nistP256: NID_X9_62_prime256v1,
        .brainpoolP256r1: NID_brainpoolP256r1,
        .brainpoolP320r1: NID_brainpoolP320r1,
        .nistP384: NID_secp384r1,
        .brainpoolP384r1: NID_brainpoolP384r1,
        .brainpoolP512r1: NID_brainpoolP512r1,
        .nistP521: NID_secp521r1
    ]

    /// Every curve of the interface.
    private(set) var curves: [Curve: LoadedCurve] = [:]

    /// Every hash function of the interface.
    private(set) var digests: [HashAlgorithm: OpaquePointer] = unsafe [:]

    /// AES-CBC for each key length in bytes.
    private(set) var cbcCiphers: [Int: OpaquePointer] = unsafe [:]

    /// AES-ECB for each key length in bytes, for single blocks.
    private(set) var blockCiphers: [Int: OpaquePointer] = unsafe [:]

    /// CMAC.
    private(set) var cmac: OpaquePointer?

    /// Loads everything.
    ///
    /// - Throws: ``CryptoError/implementationFailure`` if OpenSSL could not load a curve or an algorithm.
    init() throws(CryptoError) {
        for curve in Curve.allCases {
            curves[curve] = try Self.load(curve)
        }
        for algorithm in HashAlgorithm.allCases {
            guard let digest = unsafe xs_pace_openssl_EVP_MD_fetch(nil, Self.name(of: algorithm), nil) else {
                throw openSSLFailure()
            }

            unsafe digests[algorithm] = digest
        }
        for (byteCount, names) in Self.aesNames {
            guard let cbc = unsafe xs_pace_openssl_EVP_CIPHER_fetch(nil, names.cbc, nil) else {
                throw openSSLFailure()
            }

            unsafe cbcCiphers[byteCount] = cbc

            guard let ecb = unsafe xs_pace_openssl_EVP_CIPHER_fetch(nil, names.ecb, nil) else {
                throw openSSLFailure()
            }

            unsafe blockCiphers[byteCount] = ecb
        }

        unsafe cmac = xs_pace_openssl_EVP_MAC_fetch(nil, "CMAC", nil)
        if unsafe cmac == nil {
            throw openSSLFailure()
        }
    }

    deinit {
        for loaded in curves.values {
            unsafe xs_pace_openssl_EC_GROUP_free(loaded.group)
        }
        for unsafe digest in unsafe digests.values {
            unsafe xs_pace_openssl_EVP_MD_free(digest)
        }
        for unsafe cipher in unsafe cbcCiphers.values {
            unsafe xs_pace_openssl_EVP_CIPHER_free(cipher)
        }
        for unsafe cipher in unsafe blockCiphers.values {
            unsafe xs_pace_openssl_EVP_CIPHER_free(cipher)
        }
        unsafe xs_pace_openssl_EVP_MAC_free(cmac)
    }

    /// The name of the AES-CBC algorithm for a key length, which CMAC is parameterized with.
    ///
    /// - Parameter byteCount: The length of the key in bytes.
    /// - Returns: The name, or `nil` for a length that AES does not have.
    static func cbcName(forKeyByteCount byteCount: Int) -> String? {
        aesNames[byteCount]?.cbc
    }

    /// OpenSSL's name of a hash function.
    private static func name(of algorithm: HashAlgorithm) -> String {
        switch algorithm {
        case .sha1:
            "SHA1"
        case .sha256:
            "SHA2-256"
        }
    }

    /// Loads a curve and reads its parameters.
    ///
    /// - Throws: ``CryptoError/implementationFailure`` if the curve has no identifier or OpenSSL could not load it.
    private static func load(_ curve: Curve) throws(CryptoError) -> LoadedCurve {
        guard let identifier = identifiers[curve] else {
            throw .implementationFailure
        }
        guard let group = unsafe xs_pace_openssl_EC_GROUP_new_by_curve_name_ex(nil, nil, identifier) else {
            throw openSSLFailure()
        }

        do {
            let parameters = try unsafe readParameters(of: group)
            let orderBitCount = unsafe xs_pace_openssl_BN_num_bits(xs_pace_openssl_EC_GROUP_get0_order(group))

            return unsafe LoadedCurve(group: group, parameters: parameters, orderBitCount: orderBitCount)
        } catch {
            unsafe xs_pace_openssl_EC_GROUP_free(group)
            throw error
        }
    }

    /// Reads `(p, a, b, G, n, h)` of a group.
    private static func readParameters(of group: OpaquePointer) throws(CryptoError) -> CurveParameters {
        let context = try BignumContext()
        let prime = unsafe xs_pace_openssl_BN_new()
        let a = unsafe xs_pace_openssl_BN_new()
        let b = unsafe xs_pace_openssl_BN_new()

        defer {
            unsafe xs_pace_openssl_BN_free(prime)
            unsafe xs_pace_openssl_BN_free(a)
            unsafe xs_pace_openssl_BN_free(b)
        }

        guard unsafe xs_pace_openssl_EC_GROUP_get_curve(group, prime, a, b, context.pointer) == 1,
            let prime = unsafe prime, let a = unsafe a, let b = unsafe b,
            let order = unsafe xs_pace_openssl_EC_GROUP_get0_order(group),
            let cofactor = unsafe xs_pace_openssl_EC_GROUP_get0_cofactor(group),
            let generator = unsafe xs_pace_openssl_EC_GROUP_get0_generator(group)
        else {
            throw openSSLFailure()
        }

        let primeBytes = try unsafe minimalBytes(of: prime)

        return CurveParameters(
            prime: primeBytes,
            a: try unsafe bytes(of: a, count: primeBytes.count),
            b: try unsafe bytes(of: b, count: primeBytes.count),
            generator: try unsafe encodeUncompressed(
                generator,
                in: group,
                fieldByteCount: primeBytes.count,
                context: context
            ),
            order: try unsafe minimalBytes(of: order),
            cofactor: try unsafe minimalBytes(of: cofactor)
        )
    }

    /// The big-endian encoding of a public number without leading zero bytes.
    private static func minimalBytes(of number: OpaquePointer) throws(CryptoError) -> [UInt8] {
        let bitsPerByte: Int32 = 8
        let byteCount = (unsafe xs_pace_openssl_BN_num_bits(number) + bitsPerByte - 1) / bitsPerByte

        return try unsafe bytes(of: number, count: Int(byteCount))
    }

    /// The big-endian encoding of a public number in exactly `count` bytes.
    private static func bytes(of number: OpaquePointer, count: Int) throws(CryptoError) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: count)
        let written = result.withUnsafeMutableBufferPointer { buffer in
            unsafe xs_pace_openssl_BN_bn2binpad(number, buffer.baseAddress, Int32(count))
        }

        guard written == Int32(count) else {
            throw openSSLFailure()
        }

        return result
    }
}

/// A `BN_CTX` for one operation, which clears the temporary numbers it holds when it is released.
@safe
struct BignumContext: ~Copyable {
    /// The context; owned by this value.
    let pointer: OpaquePointer

    /// Creates a context.
    ///
    /// - Throws: ``CryptoError/implementationFailure`` if OpenSSL could not create it.
    init() throws(CryptoError) {
        guard let pointer = unsafe xs_pace_openssl_BN_CTX_secure_new() else {
            throw openSSLFailure()
        }

        unsafe self.pointer = pointer
    }

    deinit {
        unsafe xs_pace_openssl_BN_CTX_free(pointer)
    }
}

/// Clears OpenSSL's error queue of this thread, so that nothing about a failure stays behind, and returns the error.
///
/// - Returns: ``CryptoError/implementationFailure``.
func openSSLFailure() -> CryptoError {
    xs_pace_openssl_ERR_clear_error()

    return .implementationFailure
}

/// Encodes a point in uncompressed form.
///
/// - Parameters:
///   - point: The point.
///   - group: Its group.
///   - fieldByteCount: The length of a coordinate in bytes.
///   - context: The context of the operation.
/// - Returns: `04`, then both coordinates.
/// - Throws: ``CryptoError/implementationFailure`` if OpenSSL failed.
func encodeUncompressed(
    _ point: OpaquePointer,
    in group: OpaquePointer,
    fieldByteCount: Int,
    context: borrowing BignumContext
) throws(CryptoError) -> [UInt8] {
    let count = 1 + 2 * fieldByteCount
    var result = [UInt8](repeating: 0, count: count)
    let written = result.withUnsafeMutableBufferPointer { buffer in
        unsafe xs_pace_openssl_EC_POINT_point2oct(
            group,
            point,
            POINT_CONVERSION_UNCOMPRESSED,
            buffer.baseAddress,
            count,
            context.pointer
        )
    }

    guard written == count else {
        throw openSSLFailure()
    }

    return result
}
