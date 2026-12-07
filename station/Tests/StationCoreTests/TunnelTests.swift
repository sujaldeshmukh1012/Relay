import XCTest
@testable import StationCore

final class TunnelTests: XCTestCase {
    func testParsesQuickTunnelURL() {
        let log = "2026-12-07T01:00:00Z INF |  https://quiet-river-demo-1.trycloudflare.com                    |"
        XCTAssertEqual(CloudflareTunnel.parseURL(log), "https://quiet-river-demo-1.trycloudflare.com")
        XCTAssertNil(CloudflareTunnel.parseURL("https://api.trycloudflare.com/tunnel"))
        XCTAssertNil(CloudflareTunnel.parseURL("nothing here"))
    }

    func testReportsMissingBinary() {
        let t = CloudflareTunnel(executable: "/nonexistent/cloudflared")
        // An explicit but absent path is a launch failure, not "notInstalled" discovery.
        t.start(localPort: 1); Thread.sleep(forTimeInterval: 0.3)
        if case .failed = t.state {} else { XCTFail("expected failed, got \(t.state)") }
        t.stop()
    }

    func testLaunchesProcessAndPicksUpURL() throws {
        let script = FileManager.default.temporaryDirectory.appendingPathComponent("fake-cloudflared-\(UUID().uuidString)")
        try "#!/bin/sh\necho 'INF Requesting new quick Tunnel' >&2\nsleep 0.2\necho 'INF https://fake-demo-url.trycloudflare.com' >&2\nsleep 30\n".write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        let t = CloudflareTunnel(executable: script.path)
        let exp = expectation(description: "url")
        t.onState = { if case .running(let u) = $0, u == "https://fake-demo-url.trycloudflare.com" { exp.fulfill() } }
        t.start(localPort: 8787)
        wait(for: [exp], timeout: 5)
        t.stop()
        XCTAssertEqual(t.state, .off)
    }
}

final class TunnelReapTests: XCTestCase {
    func testReapsStaleTunnelFromPidFile() throws {
        // A stand-in process whose command line looks like a cloudflared tunnel, left behind by a "crashed" station.
        let script = FileManager.default.temporaryDirectory.appendingPathComponent("cloudflared")
        try? FileManager.default.createDirectory(at: script.deletingLastPathComponent(), withIntermediateDirectories: true)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("reap-\(UUID().uuidString)"); try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fake = dir.appendingPathComponent("cloudflared")
        try "#!/bin/sh\nsleep 60\n".write(to: fake, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fake.path)
        let stale = Process(); stale.executableURL = fake; stale.arguments = ["tunnel"]; try stale.run()
        let pidFile = dir.appendingPathComponent("tunnel.pid")
        try "\(stale.processIdentifier)".write(to: pidFile, atomically: true, encoding: .utf8)
        defer { stale.terminate() }

        let t = CloudflareTunnel(executable: "/nonexistent/cloudflared", pidFile: pidFile)
        t.start(localPort: 1); Thread.sleep(forTimeInterval: 0.5)
        XCTAssertFalse(stale.isRunning, "stale tunnel from a previous run must be terminated")
        XCTAssertFalse(FileManager.default.fileExists(atPath: pidFile.path))
        t.stop()
    }

    func testDoesNotKillUnrelatedProcessThatReusedThePid() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("reap-\(UUID().uuidString)"); try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let other = Process(); other.executableURL = URL(fileURLWithPath: "/bin/sleep"); other.arguments = ["30"]; try other.run()
        defer { other.terminate() }
        let pidFile = dir.appendingPathComponent("tunnel.pid")
        try "\(other.processIdentifier)".write(to: pidFile, atomically: true, encoding: .utf8)
        let t = CloudflareTunnel(executable: "/nonexistent/cloudflared", pidFile: pidFile)
        t.start(localPort: 1); Thread.sleep(forTimeInterval: 0.4)
        XCTAssertTrue(other.isRunning, "an unrelated process must never be killed")
        t.stop()
    }
}
