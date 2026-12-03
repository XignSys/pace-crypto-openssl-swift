import PACECrypto
import PACECryptoOpenSSLCore

/// The PACE crypto interface on OpenSSL's `libcrypto`.
///
/// A thin layer that translates between the interface's types and OpenSSL's functions, with no cryptography of its
/// own. Private scalars and points stay in OpenSSL's types and AES keys in ``SecretBytes``; all of them are overwritten
/// when their handles are released. Nothing is logged, and OpenSSL's error details are discarded.
///
/// A value can be used from several tasks at the same time. The handles it creates cannot: each has one owner.
public struct OpenSSLCryptoProvider: CryptoProvider {
    /// The curves and algorithms.
    let algorithms: LoadedAlgorithms

    /// Creates a provider and loads every curve and algorithm of the interface.
    ///
    /// - Throws: ``CryptoError/implementationFailure`` if OpenSSL could not load one of them.
    public init() throws(CryptoError) {
        algorithms = try LoadedAlgorithms()
    }

    // MARK: - Curves

    /// The domain parameters of `curve`, read from OpenSSL's definition of the curve.
    public func parameters(of curve: Curve) -> CurveParameters {
        loaded(curve).parameters
    }

    /// A private scalar drawn uniformly from `[1, n-1]` by OpenSSL's private random generator.
    public func randomScalar(on curve: Curve) throws(CryptoError) -> PrivateScalar {
        let loaded = loaded(curve)
        let context = try BignumContext()
        let scalar = try newSecretScalar()

        // As OpenSSL's own key generation: a value in [0, n-1], drawn again if it is zero, gives [1, n-1].
        repeat {
            guard
                unsafe xs_pace_openssl_BN_priv_rand_range_ex(
                    scalar.value,
                    xs_pace_openssl_EC_GROUP_get0_order(loaded.group),
                    0,
                    context.pointer
                ) == 1
            else {
                throw openSSLFailure()
            }
        } while unsafe xs_pace_openssl_BN_is_zero(scalar.value) == 1

        return PrivateScalar(curve: curve, storage: scalar)
    }

    /// A private scalar from its big-endian encoding, refused if its value has more bits than the order.
    public func scalar(from bytes: borrowing SecretBytes, on curve: Curve) throws(CryptoError) -> PrivateScalar {
        let loaded = loaded(curve)

        guard bytes.count > 0 else {
            throw .invalidLength
        }
        guard bytes.count <= loaded.parameters.orderByteCount else {
            throw .scalarTooLong
        }

        let scalar = try newSecretScalar()
        let converted = unsafe bytes.withUnsafeBytes { buffer in
            unsafe xs_pace_openssl_BN_bin2bn(
                buffer.assumingMemoryBound(to: UInt8.self).baseAddress,
                Int32(buffer.count),
                scalar.value
            )
        }

        guard unsafe converted != nil else {
            throw openSSLFailure()
        }

        // OpenSSL leaves its constant-time path for scalars with more bits than the order. The flag on the scalar makes
        // this count constant-time as well.
        guard unsafe xs_pace_openssl_BN_num_bits(scalar.value) <= loaded.orderBitCount else {
            throw .scalarTooLong
        }

        return PrivateScalar(curve: curve, storage: scalar)
    }

    /// The generator of `curve`.
    public func generator(of curve: Curve) throws(CryptoError) -> ECPoint {
        let loaded = loaded(curve)
        let result = try unsafe newPoint(in: loaded.group)

        guard
            unsafe xs_pace_openssl_EC_POINT_copy(result.value, xs_pace_openssl_EC_GROUP_get0_generator(loaded.group))
                == 1
        else {
            throw openSSLFailure()
        }

        return ECPoint(curve: curve, storage: result)
    }

    /// Decodes a point in uncompressed encoding and checks that it lies on the curve.
    public func decodePoint(_ encoded: [UInt8], on curve: Curve) throws(CryptoError) -> ECPoint {
        let uncompressedMarker: UInt8 = 0x04
        let loaded = loaded(curve)

        // OpenSSL also accepts the compressed and hybrid forms and the point at infinity, which the interface refuses.
        guard encoded.first == uncompressedMarker, encoded.count == 1 + 2 * loaded.parameters.fieldByteCount else {
            throw .invalidPoint
        }

        let context = try BignumContext()
        let result = try unsafe newPoint(in: loaded.group)

        // A coordinate of p or more and a point off the curve are refused here, and the second check states the rule.
        guard
            unsafe xs_pace_openssl_EC_POINT_oct2point(
                loaded.group,
                result.value,
                encoded,
                encoded.count,
                context.pointer
            ) == 1,
            unsafe xs_pace_openssl_EC_POINT_is_on_curve(loaded.group, result.value, context.pointer) == 1
        else {
            xs_pace_openssl_ERR_clear_error()
            throw .invalidPoint
        }

        return ECPoint(curve: curve, storage: result)
    }

    /// Encodes a point in uncompressed encoding.
    public func encode(_ point: borrowing ECPoint) throws(CryptoError) -> [UInt8] {
        let storage = try storage(of: point)
        let loaded = loaded(point.curve)
        let context = try BignumContext()

        return try unsafe encodeUncompressed(
            storage.value,
            in: loaded.group,
            fieldByteCount: loaded.parameters.fieldByteCount,
            context: context
        )
    }

    /// The sum `P + Q`; OpenSSL's point addition does not run in constant time.
    public func add(_ first: borrowing ECPoint, _ second: borrowing ECPoint) throws(CryptoError) -> ECPoint {
        let firstStorage = try storage(of: first)
        let secondStorage = try storage(of: second)

        guard first.curve == second.curve else {
            throw .curveMismatch
        }

        let loaded = loaded(first.curve)
        let context = try BignumContext()
        let result = try unsafe newPoint(in: loaded.group)

        guard
            unsafe xs_pace_openssl_EC_POINT_add(
                loaded.group,
                result.value,
                firstStorage.value,
                secondStorage.value,
                context.pointer
            ) == 1
        else {
            throw openSSLFailure()
        }

        return try unsafe finite(result, in: loaded.group, curve: first.curve)
    }

    /// The product `[k]P`, on OpenSSL's constant-time path.
    public func multiply(
        _ point: borrowing ECPoint,
        by scalar: borrowing PrivateScalar
    ) throws(CryptoError) -> ECPoint {
        let result = try product(point, scalar)

        return ECPoint(curve: point.curve, storage: result)
    }

    /// The x-coordinate of `[k]P`, computed as OpenSSL's own ECDH does.
    public func sharedSecret(
        _ scalar: borrowing PrivateScalar,
        _ point: borrowing ECPoint
    ) throws(CryptoError) -> SecretBytes {
        let product = try product(point, scalar)
        let loaded = loaded(point.curve)
        let context = try BignumContext()
        let xCoordinate = try newSecretScalar()

        guard
            unsafe xs_pace_openssl_EC_POINT_get_affine_coordinates(
                loaded.group,
                product.value,
                xCoordinate.value,
                nil,
                context.pointer
            ) == 1
        else {
            throw openSSLFailure()
        }

        let count = loaded.parameters.fieldByteCount
        var secret = SecretBytes(count: count)
        let written = unsafe secret.withUnsafeMutableBytes { buffer in
            unsafe xs_pace_openssl_BN_bn2binpad(
                xCoordinate.value,
                buffer.assumingMemoryBound(to: UInt8.self).baseAddress,
                Int32(count)
            )
        }

        guard written == Int32(count) else {
            throw openSSLFailure()
        }

        return secret
    }

    // MARK: - Helpers

    /// A curve of the interface; every one was loaded when the provider was created.
    private func loaded(_ curve: Curve) -> LoadedCurve {
        guard let loaded = algorithms.curves[curve] else {
            preconditionFailure("Every curve is loaded when the provider is created.")
        }

        return loaded
    }

    /// A new zero number in OpenSSL's clearing allocation that uses OpenSSL's constant-time paths.
    private func newSecretScalar() throws(CryptoError) -> OpenSSLScalar {
        guard let value = unsafe xs_pace_openssl_BN_secure_new() else {
            throw openSSLFailure()
        }

        unsafe xs_pace_openssl_BN_set_flags(value, BN_FLG_CONSTTIME)

        return unsafe OpenSSLScalar(takingOver: value)
    }

    /// A new point of a group.
    private func newPoint(in group: OpaquePointer) throws(CryptoError) -> OpenSSLPoint {
        guard let value = unsafe xs_pace_openssl_EC_POINT_new(group) else {
            throw openSSLFailure()
        }

        return unsafe OpenSSLPoint(takingOver: value)
    }

    /// A handle for `point`, refused if it is the point at infinity.
    private func finite(
        _ point: OpenSSLPoint,
        in group: OpaquePointer,
        curve: Curve
    ) throws(CryptoError) -> ECPoint {
        guard unsafe xs_pace_openssl_EC_POINT_is_at_infinity(group, point.value) != 1 else {
            throw .pointAtInfinity
        }

        return ECPoint(curve: curve, storage: point)
    }

    /// The product `[k]P`, with exactly one point and one scalar, which is OpenSSL's constant-time path on every curve.
    private func product(
        _ point: borrowing ECPoint,
        _ scalar: borrowing PrivateScalar
    ) throws(CryptoError) -> OpenSSLPoint {
        let pointStorage = try storage(of: point)

        guard let scalarStorage = scalar.storage as? OpenSSLScalar else {
            throw .foreignHandle
        }
        guard point.curve == scalar.curve else {
            throw .curveMismatch
        }

        let loaded = loaded(point.curve)
        let context = try BignumContext()
        let result = try unsafe newPoint(in: loaded.group)

        guard
            unsafe xs_pace_openssl_EC_POINT_mul(
                loaded.group,
                result.value,
                nil,
                pointStorage.value,
                scalarStorage.value,
                context.pointer
            ) == 1
        else {
            throw openSSLFailure()
        }
        guard unsafe xs_pace_openssl_EC_POINT_is_at_infinity(loaded.group, result.value) != 1 else {
            throw .pointAtInfinity
        }

        return result
    }

    /// The implementation's storage of a point.
    private func storage(of point: borrowing ECPoint) throws(CryptoError) -> OpenSSLPoint {
        guard let storage = point.storage as? OpenSSLPoint else {
            throw .foreignHandle
        }

        return storage
    }
}
