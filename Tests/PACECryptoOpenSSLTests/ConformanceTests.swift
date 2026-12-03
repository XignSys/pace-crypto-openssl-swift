import PACECrypto
import PACECryptoConformance
import PACECryptoOpenSSL
import Testing

/// The implementation against the interface's conformance suite, with its published test vectors.
@Suite("Conformance")
struct ConformanceTests {
    @Test("the implementation passes", arguments: ConformanceCheck.all)
    func passes(_ check: ConformanceCheck) throws {
        try check.run(on: OpenSSLCryptoProvider())
    }
}

/// One provider used from several tasks at the same time.
@Suite("Concurrency")
struct ConcurrencyTests {
    /// The number of tasks that run at the same time.
    private static let taskCount = 32

    @Test("tasks that share a provider get correct results")
    func sharedProvider() async throws {
        let provider = try OpenSSLCryptoProvider()

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<Self.taskCount {
                group.addTask {
                    for curve in Curve.allCases {
                        try Self.agreeOnSecret(on: curve, provider)
                    }
                }
            }
            try await group.waitForAll()
        }
    }

    /// Two random key pairs on `curve` must reach the same shared secret.
    private static func agreeOnSecret(on curve: Curve, _ provider: OpenSSLCryptoProvider) throws {
        let g = try provider.generator(of: curve)
        let a = try provider.randomScalar(on: curve)
        let b = try provider.randomScalar(on: curve)
        let publicA = try provider.multiply(g, by: a)
        let publicB = try provider.multiply(g, by: b)
        let secretA = try provider.sharedSecret(a, publicB)
        let secretB = try provider.sharedSecret(b, publicA)
        let same = try unsafe provider.hash(.sha256, of: secretA).withUnsafeBytes { digestA in
            try unsafe provider.hash(.sha256, of: secretB).withUnsafeBytes { digestB in
                unsafe digestA.elementsEqual(digestB)
            }
        }

        #expect(same)
    }
}
