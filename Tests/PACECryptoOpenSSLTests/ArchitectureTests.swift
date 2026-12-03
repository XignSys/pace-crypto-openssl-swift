import Foundation
import Testing

/// Rules on the sources of the library targets, checked by reading the files under `Sources/`.
///
/// The compiler cannot prevent a target from importing a system module such as `CryptoKit` or from writing to the
/// console, so these tests do: the implementation reaches cryptography through OpenSSL only, and nothing in it writes
/// anything anywhere.
@Suite("Architecture")
struct ArchitectureTests {
    /// The modules each library target may import; a target without an entry fails the test.
    ///
    /// `PACECryptoOpenSSLCore` is the binary framework with OpenSSL; `Darwin` gives `memset_s`, which overwrites memory
    /// without being removed by the optimizer.
    static let allowedImports: [String: Set<String>] = [
        "PACECryptoOpenSSL": ["PACECrypto", "PACECryptoOpenSSLCore", "Darwin"]
    ]

    /// Modules that only one file of a target may import, by `<target>/<file name>`.
    static let allowedImportsInFile: [String: Set<String>] = [:]

    /// Calls that write to the console or a log: passwords, keys, nonces and APDU payloads must never reach one.
    static let forbiddenCalls = [
        "print", "debugPrint", "dump", "NSLog", "os_log", "Logger", "printf", "fprintf", "fputs", "puts",
        "FileHandle.standardError", "FileHandle.standardOutput"
    ]

    @Test("every library target has an import rule and at least one source file")
    func everyTargetIsChecked() throws {
        let sources = try SourceFiles.load()

        #expect(Set(sources.keys) == Set(Self.allowedImports.keys))
        for (target, files) in sources {
            #expect(!files.isEmpty, "no source file found in Sources/\(target)")
        }

        let filesWithRules = Set(sources.flatMap { target, files in files.map { "\(target)/\($0.name)" } })

        for file in Self.allowedImportsInFile.keys {
            #expect(filesWithRules.contains(file), "the file rule \(file) names no source file")
        }
    }

    @Test("library targets import only the modules of their rule")
    func importsAreAllowed() throws {
        var violations: [String] = []

        for (target, files) in try SourceFiles.load() {
            let allowedInTarget = Self.allowedImports[target] ?? []

            for file in files {
                let allowed = allowedInTarget.union(Self.allowedImportsInFile["\(target)/\(file.name)"] ?? [])

                for module in try file.importedModules() where !allowed.contains(module) {
                    violations.append("\(file.name) imports \(module)")
                }
            }
        }

        #expect(violations.isEmpty, "\(violations)")
    }

    @Test("library targets write nothing to the console or a log")
    func nothingIsLogged() throws {
        var violations: [String] = []

        for (_, files) in try SourceFiles.load() {
            for file in files {
                for call in try file.calls(of: Self.forbiddenCalls) {
                    violations.append("\(file.name) calls \(call)")
                }
            }
        }

        #expect(violations.isEmpty, "\(violations)")
    }
}

/// A Swift source file of a library target, with its comments removed.
struct SourceFile {
    /// The file name, for the messages of the tests.
    let name: String

    /// The lines of the file, each cut at the start of a `//` comment.
    let lines: [String]

    /// Reads the file at `url`.
    init(url: URL) throws {
        name = url.lastPathComponent
        lines = try String(contentsOf: url, encoding: .utf8)
            .components(separatedBy: .newlines)
            .map { line in
                guard let comment = line.range(of: "//") else {
                    return line
                }

                return String(line[..<comment.lowerBound])
            }
    }

    /// The modules the file imports, whatever the access level or the kind of import.
    func importedModules() throws -> [String] {
        let pattern =
            #"^\s*(?:@\w+\s+)*(?:(?:public|package|internal|fileprivate|private)\s+)?import\s+"#
            + #"(?:(?:typealias|struct|class|enum|protocol|let|var|func)\s+)?([A-Za-z_][A-Za-z0-9_]*)"#
        let expression = try NSRegularExpression(pattern: pattern)

        return lines.compactMap { line in
            let range = NSRange(line.startIndex..., in: line)

            guard
                let match = expression.firstMatch(in: line, range: range),
                let module = Range(match.range(at: 1), in: line)
            else {
                return nil
            }

            return String(line[module])
        }
    }

    /// The names of `calls` that the file calls or uses.
    func calls(of calls: [String]) throws -> [String] {
        try calls.filter { call in
            let escaped = NSRegularExpression.escapedPattern(for: call)
            let expression = try NSRegularExpression(pattern: #"(?<![\w.])"# + escaped + #"(?:\s*\(|\b)"#)

            return lines.contains { line in
                expression.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)) != nil
            }
        }
    }
}

/// The Swift source files of every library target, by target name.
enum SourceFiles {
    /// Reads every `.swift` file below `Sources/<target>/` of this package.
    static func load() throws -> [String: [SourceFile]] {
        let packageRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let sourcesDirectory = packageRoot.appendingPathComponent("Sources")
        let fileManager = FileManager.default
        var result: [String: [SourceFile]] = [:]

        for target in try fileManager.contentsOfDirectory(atPath: sourcesDirectory.path) where !target.hasPrefix(".") {
            let targetDirectory = sourcesDirectory.appendingPathComponent(target)
            let enumerator = fileManager.enumerator(at: targetDirectory, includingPropertiesForKeys: nil)
            var files: [SourceFile] = []

            while let url = enumerator?.nextObject() as? URL {
                if url.pathExtension == "swift" {
                    files.append(try SourceFile(url: url))
                }
            }

            result[target] = files
        }

        return result
    }
}
