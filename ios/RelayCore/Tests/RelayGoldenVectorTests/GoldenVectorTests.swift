import XCTest
import RelayProtocol
import RelayConformance

/// Category: golden-vector. Consumes core/conformance/vectors/*.json (read-only) and checks this implementation.
final class GoldenVectorTests: XCTestCase {
    static func vectorsDirectory(file: StaticString = #filePath) -> URL {
        var u = URL(fileURLWithPath: "\(file)")
        for _ in 0..<8 {
            u.deleteLastPathComponent()
            let c = u.appendingPathComponent("core/conformance/vectors")
            if FileManager.default.fileExists(atPath: c.appendingPathComponent("manifest.json").path) { return c }
        }
        fatalError("core/conformance/vectors not found above \(file)")
    }

    func testAllGoldenVectors() throws {
        let runner = GoldenVectorRunner(vectorsDirectory: Self.vectorsDirectory())
        let results = runner.runAll()
        XCTAssertGreaterThan(results.count, 100, "suspiciously few vector checks executed")
        var failed = 0
        for r in results where !r.passed { failed += 1; XCTFail("[\(r.category)] \(r.name): \(r.detail)") }
        print("GOLDEN-VECTOR SUMMARY: \(results.count - failed)/\(results.count) passed, \(failed) failed")
    }

    func testVectorFilesPresent() throws {
        let d = Self.vectorsDirectory()
        for f in ["auth", "canonical-cose", "capabilities", "fabric", "negative", "prosp"] {
            XCTAssertTrue(FileManager.default.fileExists(atPath: d.appendingPathComponent("\(f).json").path), f)
        }
    }
}
