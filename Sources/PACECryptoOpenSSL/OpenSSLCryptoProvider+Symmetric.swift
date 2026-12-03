import PACECrypto
import PACECryptoOpenSSLCore

/// A run of an AES cipher: what OpenSSL needs to initialise it.
@safe
private struct CipherOperation {
    /// The fetched cipher.
    let cipher: OpaquePointer

    /// The key.
    let key: OpenSSLAESKey

    /// The initialisation vector, or `nil` for a cipher without one.
    let iv: [UInt8]?

    /// Whether to encrypt; otherwise the cipher decrypts.
    let encrypting: Bool
}

/// The hash functions, AES and the comparison of the interface.
extension OpenSSLCryptoProvider {
    // MARK: - Hash functions

    /// The hash of `input`.
    public func hash(_ algorithm: HashAlgorithm, of input: borrowing SecretBytes) throws(CryptoError) -> SecretBytes {
        guard let digest = unsafe algorithms.digests[algorithm] else {
            throw .implementationFailure
        }

        var output = SecretBytes(count: algorithm.digestByteCount)
        var written: UInt32 = 0
        let status = unsafe input.withUnsafeBytes { source in
            unsafe output.withUnsafeMutableBytes { target in
                unsafe xs_pace_openssl_EVP_Digest(
                    source.baseAddress,
                    source.count,
                    target.assumingMemoryBound(to: UInt8.self).baseAddress,
                    &written,
                    digest,
                    nil
                )
            }
        }

        guard status == 1, Int(written) == algorithm.digestByteCount else {
            throw openSSLFailure()
        }

        return output
    }

    // MARK: - AES

    /// An AES key from its bytes, which the key takes over.
    public func aesKey(_ bytes: consuming SecretBytes) throws(CryptoError) -> AESKey {
        let byteCount = bytes.count

        guard AESKey.keyByteCounts.contains(byteCount) else {
            throw .invalidLength
        }

        return AESKey(byteCount: byteCount, storage: OpenSSLAESKey(takingOver: bytes))
    }

    /// Encrypts whole blocks with AES-CBC without padding.
    public func encryptCBC(_ data: [UInt8], iv: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8] {
        try checkCBCLengths(data: data, iv: iv)

        let storage = try storage(of: key)

        return try unsafe encryptWholeBlocks(data, iv: iv, cipher: cipher(algorithms.cbcCiphers, key), key: storage)
    }

    /// Decrypts whole blocks with AES-CBC without padding.
    public func decryptCBC(_ data: [UInt8], iv: [UInt8], key: borrowing AESKey) throws(CryptoError) -> SecretBytes {
        try checkCBCLengths(data: data, iv: iv)

        let storage = try storage(of: key)
        let cipher = try unsafe cipher(algorithms.cbcCiphers, key)

        // OpenSSL requires room for one more block than the input, also if it will not use it.
        var output = SecretBytes(count: data.count + AESKey.blockByteCount)
        let written = unsafe output.withUnsafeMutableBytes { target in
            unsafe runCipher(
                CipherOperation(cipher: cipher, key: storage, iv: iv, encrypting: false),
                input: data,
                output: target
            )
        }

        guard written == data.count else {
            throw openSSLFailure()
        }

        return output.prefix(data.count)
    }

    /// Encrypts a single block with AES.
    public func encryptBlock(_ block: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8] {
        guard block.count == AESKey.blockByteCount else {
            throw .invalidLength
        }

        let storage = try storage(of: key)

        return try unsafe encryptWholeBlocks(block, iv: nil, cipher: cipher(algorithms.blockCiphers, key), key: storage)
    }

    /// The full-length AES-CMAC of `data`.
    public func cmac(_ data: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8] {
        let storage = try storage(of: key)

        // OSSL_PARAM keeps pointers to both strings, so they must stay valid until EVP_MAC_init has returned.
        var parameterName = Array("cipher".utf8CString)

        guard var cipherName = LoadedAlgorithms.cbcName(forKeyByteCount: key.byteCount).map({ Array($0.utf8CString) }),
            let context = unsafe xs_pace_openssl_EVP_MAC_CTX_new(algorithms.cmac)
        else {
            throw openSSLFailure()
        }

        defer {
            unsafe xs_pace_openssl_EVP_MAC_CTX_free(context)
        }

        var output = [UInt8](repeating: 0, count: AESKey.blockByteCount)
        var written = 0
        let initialized = parameterName.withUnsafeMutableBufferPointer { parameterNameBuffer in
            cipherName.withUnsafeMutableBufferPointer { cipherNameBuffer in
                let parameters = unsafe [
                    xs_pace_openssl_OSSL_PARAM_construct_utf8_string(
                        parameterNameBuffer.baseAddress,
                        cipherNameBuffer.baseAddress,
                        0
                    ),
                    xs_pace_openssl_OSSL_PARAM_construct_end()
                ]

                return unsafe storage.bytes.withUnsafeBytes { keyBytes in
                    unsafe xs_pace_openssl_EVP_MAC_init(
                        context,
                        keyBytes.assumingMemoryBound(to: UInt8.self).baseAddress,
                        keyBytes.count,
                        parameters
                    )
                }
            }
        }
        guard initialized == 1, unsafe xs_pace_openssl_EVP_MAC_update(context, data, data.count) == 1 else {
            throw openSSLFailure()
        }

        let succeeded = unsafe xs_pace_openssl_EVP_MAC_final(context, &output, &written, AESKey.blockByteCount) == 1

        guard succeeded, written == AESKey.blockByteCount else {
            throw openSSLFailure()
        }

        return output
    }

    // MARK: - Comparison

    /// Whether `a` and `b` are equal, with OpenSSL's constant-time comparison.
    public func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else {
            return false
        }

        return unsafe xs_pace_openssl_CRYPTO_memcmp(a, b, a.count) == 0
    }

    // MARK: - Helpers

    /// The implementation's storage of an AES key.
    private func storage(of key: borrowing AESKey) throws(CryptoError) -> OpenSSLAESKey {
        guard let storage = key.storage as? OpenSSLAESKey else {
            throw .foreignHandle
        }

        return storage
    }

    /// Checks the lengths the CBC operations accept.
    private func checkCBCLengths(data: [UInt8], iv: [UInt8]) throws(CryptoError) {
        guard data.count.isMultiple(of: AESKey.blockByteCount), iv.count == AESKey.blockByteCount else {
            throw .invalidLength
        }
    }

    /// The cipher for the length of a key.
    private func cipher(
        _ ciphers: [Int: OpaquePointer],
        _ key: borrowing AESKey
    ) throws(CryptoError) -> OpaquePointer {
        guard let cipher = unsafe ciphers[key.byteCount] else {
            throw .implementationFailure
        }

        return unsafe cipher
    }

    /// Encrypts whole blocks.
    private func encryptWholeBlocks(
        _ data: [UInt8],
        iv: [UInt8]?,
        cipher: OpaquePointer,
        key: OpenSSLAESKey
    ) throws(CryptoError) -> [UInt8] {
        // OpenSSL requires room for one more block than the input, also if it will not use it.
        var output = [UInt8](repeating: 0, count: data.count + AESKey.blockByteCount)
        let written = output.withUnsafeMutableBytes { target in
            unsafe runCipher(
                CipherOperation(cipher: cipher, key: key, iv: iv, encrypting: true),
                input: data,
                output: target
            )
        }

        guard written == data.count else {
            throw openSSLFailure()
        }

        output.removeLast(AESKey.blockByteCount)

        return output
    }

    /// Runs a cipher without padding over whole blocks.
    ///
    /// - Parameters:
    ///   - operation: The cipher, its key and initialisation vector, and the direction.
    ///   - input: The whole blocks to process.
    ///   - output: The buffer for the result, one block longer than the input.
    /// - Returns: The number of bytes written, or `nil` if OpenSSL failed.
    private func runCipher(
        _ operation: CipherOperation,
        input: [UInt8],
        output: UnsafeMutableRawBufferPointer
    ) -> Int? {
        guard !input.isEmpty else {
            return 0
        }
        guard let context = unsafe xs_pace_openssl_EVP_CIPHER_CTX_new() else {
            return nil
        }

        defer {
            unsafe xs_pace_openssl_EVP_CIPHER_CTX_free(context)
        }

        let target = unsafe output.assumingMemoryBound(to: UInt8.self).baseAddress
        let initialized = unsafe operation.key.bytes.withUnsafeBytes { keyBytes in
            unsafe xs_pace_openssl_EVP_CipherInit_ex2(
                context,
                operation.cipher,
                keyBytes.assumingMemoryBound(to: UInt8.self).baseAddress,
                operation.iv,
                operation.encrypting ? 1 : 0,
                nil
            )
        }
        var updated: Int32 = 0
        var finished: Int32 = 0

        guard initialized == 1, unsafe xs_pace_openssl_EVP_CIPHER_CTX_set_padding(context, 0) == 1,
            unsafe xs_pace_openssl_EVP_CipherUpdate(context, target, &updated, input, Int32(input.count)) == 1,
            unsafe xs_pace_openssl_EVP_CipherFinal_ex(context, target.map { unsafe $0 + Int(updated) }, &finished) == 1
        else {
            return nil
        }

        return Int(updated) + Int(finished)
    }
}
