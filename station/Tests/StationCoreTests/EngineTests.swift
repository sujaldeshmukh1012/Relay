import XCTest
import RelayProtocol
import RelayStore
import RelayKit
@testable import StationCore

/// Category: unit + local-integration (real HTTP server on loopback, real SQLite, real signatures; no radios, no cloud).
final class EngineTests: XCTestCase {
    var dir: URL!
    var engine: StationEngine!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("station-test-\(UUID().uuidString)")
        engine = try StationEngine.open(dir: dir)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    struct Client {
        let identity: DeviceIdentity, node: RelayNode
        func message(_ body: String) throws -> Data { try node.createMessage(body).transferRecord }
    }

    func enrolledClient(roles: UInt32 = RelayNode.allRoles) throws -> Client {
        let id = DeviceIdentity.generate()
        let blob = try ProvisioningBlob(encoded: Data(hexString: try engine.enroll(coseKeyHex: id.coseKey.encoded.hexString, roles: roles))!)
        let store = try ObjectStore(path: dir.appendingPathComponent("client-\(UUID().uuidString).db").path)
        let node = RelayNode(identity: id, store: store)
        try node.provision(workspaceID: blob.workspaceID, authorityKeys: [blob.authorityKey],
                           credentialRecord: SignedObject.record(objectID: Hash.sha256(try COSE.parse(blob.credentialCOSE).payload), cose: try COSE.parse(blob.credentialCOSE).encoded), currentEpoch: blob.workspaceEpoch)
        return Client(identity: id, node: node)
    }

    // MARK: HTTP helpers

    func serve() throws -> (HTTPServer, String) {
        let api = StationAPI(engine: engine)
        let s = HTTPServer { api.handle($0) }
        try s.start(port: 0)
        return (s, "http://127.0.0.1:\(s.port)")
    }

    @discardableResult
    func call(_ base: String, _ method: String, _ path: String, body: Data = Data(), as c: Client? = nil, header: String? = nil) async throws -> (Int, [String: Any]) {
        var r = URLRequest(url: URL(string: base + path)!); r.httpMethod = method
        if !body.isEmpty { r.httpBody = body; r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        if let h = header { r.setValue(h, forHTTPHeaderField: "X-Relay-Auth") }
        else if let c { r.setValue(try StationClientAuth.header(identity: c.identity, method: method, target: path, body: body), forHTTPHeaderField: "X-Relay-Auth") }
        let (d, resp) = try await URLSession.shared.data(for: r)
        return ((resp as! HTTPURLResponse).statusCode, (try? JSONSerialization.jsonObject(with: d) as? [String: Any]) ?? [:])
    }
    func json(_ o: Any) -> Data { try! JSONSerialization.data(withJSONObject: o) }

    // MARK: tests

    func testStationIsItsOwnAuthorityAndIsStable() throws {
        XCTAssertEqual(engine.workspaceID.count, 32)
        XCTAssertTrue(engine.node.trust!.isAuthority(engine.stationID))
        let again = try StationEngine.open(dir: dir)
        XCTAssertEqual(again.stationID, engine.stationID); XCTAssertEqual(again.workspaceID, engine.workspaceID)
        let mode = (try FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent("authority.key").path)[.posixPermissions] as! NSNumber).intValue
        XCTAssertEqual(mode & 0o077, 0, "authority key must not be group/world readable")
    }

    func testPublicEndpointsAndAuthRequired() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let (hc, _) = try await call(base, "GET", "/healthz"); XCTAssertEqual(hc, 200)
        let (ic, info) = try await call(base, "GET", "/v1/info"); XCTAssertEqual(ic, 200)
        XCTAssertEqual(info["workspaceId"] as? String, engine.workspaceID.hexString)
        XCTAssertNotNil(info["stationKey"])
        let (c1, _) = try await call(base, "GET", "/v1/records"); XCTAssertEqual(c1, 401)
        let (c2, _) = try await call(base, "POST", "/v1/records", body: json(["records": []])); XCTAssertEqual(c2, 401)
    }

    func testEnrolledDeviceUploadsAndPulls() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let c = try enrolledClient()
        let m1 = try c.message("RL1|B|1700000000|hello"), m2 = try c.message("RL1|A|1700000001|bridge closed")
        let body = json(["records": [m1.hexString, m2.hexString]])
        let (code, res) = try await call(base, "POST", "/v1/records", body: body, as: c)
        XCTAssertEqual(code, 200)
        XCTAssertEqual((res["results"] as! [[String: Any]]).map { $0["status"] as! String }, ["stored", "stored"])
        // idempotent
        let (_, again) = try await call(base, "POST", "/v1/records", body: json(["records": [m1.hexString]]), as: c)
        XCTAssertEqual((again["results"] as! [[String: Any]]).first?["status"] as? String, "duplicate")
        // pull with cursor + paging
        let (_, p1) = try await call(base, "GET", "/v1/records?after=0&limit=1", as: c)
        XCTAssertEqual((p1["records"] as! [[String: Any]]).count, 1); XCTAssertEqual(p1["more"] as? Bool, true)
        let cursor = (p1["next"] as! NSNumber).intValue
        let (_, p2) = try await call(base, "GET", "/v1/records?after=\(cursor)&limit=100", as: c)
        let rest = p2["records"] as! [[String: Any]]
        XCTAssertTrue(rest.contains { ($0["record"] as? String) == m2.hexString })
        // everything pulled re-verifies at an independent node (the station is a transport, not a trust root for others)
        let other = try enrolledClient()
        for r in (p1["records"] as! [[String: Any]]) + rest { _ = try other.node.accept(record: Data(hexString: r["record"] as! String)!, source: .imported) }
        XCTAssertTrue(other.node.store.contains(try SignedObject.parse(transferRecord: m2, keyResolver: c.node.keyResolver).objectID))
        XCTAssertEqual(engine.status().records, 4, "2 messages + two ENROLLs (client, independent node)")
    }

    func testRejectedRecordsAreLoggedWithReason() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let c = try enrolledClient()
        var bad = try c.message("RL1|B|1|x"); bad[bad.count - 3] ^= 0x01
        let (_, res) = try await call(base, "POST", "/v1/records", body: json(["records": [bad.hexString, "zz"]]), as: c)
        XCTAssertEqual(res["error"] as? String, "records must be hex")
        let (code, r2) = try await call(base, "POST", "/v1/records", body: json(["records": [bad.hexString]]), as: c)
        XCTAssertEqual(code, 200)
        XCTAssertEqual((r2["results"] as! [[String: Any]]).first?["status"] as? String, "rejected")
        XCTAssertEqual(engine.ingestLog().first?.result, "rejected")
        XCTAssertFalse(engine.ingestLog().first?.detail.isEmpty ?? true)
    }

    func testOutsiderAndRevokedAreRefused() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let outsider = Client(identity: .generate(), node: RelayNode(identity: .generate(), store: try ObjectStore(path: dir.appendingPathComponent("o.db").path)))
        let (oc, _) = try await call(base, "GET", "/v1/records", as: outsider); XCTAssertEqual(oc, 403)
        let c = try enrolledClient()
        let (ok, _) = try await call(base, "GET", "/v1/records", as: c); XCTAssertEqual(ok, 200)
        try engine.revoke(deviceHex: c.identity.deviceID.hexString)
        let (rc, _) = try await call(base, "GET", "/v1/records", as: c); XCTAssertEqual(rc, 403)
        XCTAssertEqual(engine.nodes().first { $0.deviceID == c.identity.deviceID }?.trust, .revoked)
    }

    func testRequestAuthRejectsReplayStaleAndBodySwap() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let c = try enrolledClient()
        let h = try StationClientAuth.header(identity: c.identity, method: "GET", target: "/v1/records", body: Data())
        let (a, _) = try await call(base, "GET", "/v1/records", header: h); XCTAssertEqual(a, 200)
        let (b, _) = try await call(base, "GET", "/v1/records", header: h); XCTAssertEqual(b, 401, "replayed header")
        let stale = try StationClientAuth.header(identity: c.identity, method: "GET", target: "/v1/records", body: Data(), nowSeconds: Int64(Date().timeIntervalSince1970) - 3600)
        let (st, _) = try await call(base, "GET", "/v1/records", header: stale); XCTAssertEqual(st, 401)
        let signedFor = json(["records": []])
        let swapped = try StationClientAuth.header(identity: c.identity, method: "POST", target: "/v1/records", body: signedFor)
        let (sw, _) = try await call(base, "POST", "/v1/records", body: json(["records": ["00"]]), header: swapped); XCTAssertEqual(sw, 401, "signature covers the body")
        let other = try StationClientAuth.header(identity: c.identity, method: "GET", target: "/v1/records?after=0", body: Data())
        let (pp, _) = try await call(base, "GET", "/v1/records?after=5", header: other); XCTAssertEqual(pp, 401, "signature covers the path and query")
    }

    func testTelemetryAndMapPointsAreHonest() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let phone = try enrolledClient(), beacon = try enrolledClient()
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let withFix = json(["ts": now, "platform": "ios", "battery": 81, "location": ["lat": 37.7749, "lon": -122.4194, "accuracy": 9.5, "fixTs": now - 2000]])
        let noFix = json(["ts": now, "platform": "esp32-s3", "battery": 70, "location": NSNull()])
        let st1 = try await call(base, "POST", "/v1/telemetry", body: withFix, as: phone).0; XCTAssertEqual(st1, 200)
        let st2 = try await call(base, "POST", "/v1/telemetry", body: noFix, as: beacon).0; XCTAssertEqual(st2, 200)
        let nodes = engine.nodes()
        let p = nodes.first { $0.deviceID == phone.identity.deviceID }!, b = nodes.first { $0.deviceID == beacon.identity.deviceID }!
        XCTAssertEqual(p.lat, 37.7749); XCTAssertEqual(p.battery, 81); XCTAssertEqual(p.platform, "ios")
        XCTAssertNil(b.lat, "a node without a fix must have no position"); XCTAssertEqual(b.platform, "esp32-s3")
        let pts = engine.mapPoints()
        XCTAssertEqual(pts.filter { $0.kind == .node }.count, 1)
        XCTAssertFalse(pts.contains { $0.id == "n-" + b.id })
        // validation
        let st3 = try await call(base, "POST", "/v1/telemetry", body: json(["ts": now, "location": ["lat": 99, "lon": 0]]), as: phone).0; XCTAssertEqual(st3, 400)
        let st4 = try await call(base, "POST", "/v1/telemetry", body: json(["ts": 5]), as: phone).0; XCTAssertEqual(st4, 400)
        let st5 = try await call(base, "POST", "/v1/telemetry", body: json(["ts": now, "battery": 400]), as: phone).0; XCTAssertEqual(st5, 400)
        XCTAssertEqual(engine.telemetry().count, 2, "rejected reports are not stored")
        XCTAssertTrue(engine.telemetry().first!.raw.contains("\"ts\""), "raw JSON kept verbatim")
    }

    func testHelpRequestWithLocationAppearsOnMapFromSignedRecord() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let c = try enrolledClient()
        let help = try c.message("RL1|H|1700000000|need=medical,water;people=3;lat=37.77490;lon=-122.41940;acc=12;bat=40;note=Trapped")
        let nolocation = try c.message("RL1|H|1700000001|need=food;people=1;note=No GPS")
        let bogus = try c.message("RL1|H|1700000002|need=food;lat=500;lon=0;note=bad")
        _ = try await call(base, "POST", "/v1/records", body: json(["records": [help, nolocation, bogus].map(\.hexString)]), as: c)
        let pts = engine.mapPoints().filter { $0.kind == .helpRequest }
        XCTAssertEqual(pts.count, 1); XCTAssertEqual(pts[0].lat, 37.7749); XCTAssertEqual(pts[0].source, "signed record")
    }

    func testExportsAndApiAudit() async throws {
        let (s, base) = try serve(); defer { s.stop() }
        let c = try enrolledClient()
        _ = try await call(base, "POST", "/v1/records", body: json(["records": [try c.message("RL1|B|1|a,\"b\"").hexString]]), as: c)
        _ = try await call(base, "GET", "/v1/records", header: "garbage")
        XCTAssertTrue(engine.exportCSV("records").contains("RL1|B|1|a,\"\"b\"\""))
        XCTAssertTrue(engine.exportCSV("log").hasPrefix("seq,at_utc"))
        XCTAssertTrue(engine.apiLog().contains { $0.status == 401 && $0.detail.contains("malformed") })
        XCTAssertEqual(engine.rawRecord(objectID: engine.records().first!.objectID)?.isEmpty, false)
    }

    func testRestartKeepsEverything() async throws {
        let (s, base) = try serve()
        let c = try enrolledClient()
        _ = try await call(base, "POST", "/v1/records", body: json(["records": [try c.message("RL1|B|1|persist").hexString]]), as: c)
        s.stop()
        let reopened = try StationEngine.open(dir: dir)
        XCTAssertTrue(reopened.records().contains { $0.summary.contains("persist") })
        XCTAssertNotNil(reopened.node.trust?.members[c.identity.deviceID], "membership replayed from stored authority updates")
    }
}

final class ImportTests: XCTestCase {
    func testImportsEarlierEnrollmentsSoDevicesCanAuthenticate() throws {
        // A relay-tool style authority folder: key, workspace id, and a blob for a device enrolled before the station existed.
        let src = FileManager.default.temporaryDirectory.appendingPathComponent("tool-ws-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        let authority = DeviceIdentity.generate()
        let ws = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        try authority.privateKey.rawRepresentation.write(to: src.appendingPathComponent("authority.key"))
        try ws.hexString.write(to: src.appendingPathComponent("workspace.hex"), atomically: true, encoding: .utf8)
        let phone = DeviceIdentity.generate()
        let cred = try RelayNode.issueEnrollment(authority: authority, workspaceID: ws, subject: phone.coseKey, roles: 0x1B, sequence: 2)
        try ProvisioningBlob.make(workspaceID: ws, authority: authority.coseKey, credential: cred).encoded.hexString.write(to: src.appendingPathComponent("phone.blob.hex"), atomically: true, encoding: .utf8)
        let foreign = try RelayNode.issueEnrollment(authority: authority, workspaceID: Data(repeating: 9, count: 32), subject: DeviceIdentity.generate().coseKey, roles: 0x13, sequence: 1)
        try ProvisioningBlob.make(workspaceID: Data(repeating: 9, count: 32), authority: authority.coseKey, credential: foreign).encoded.hexString.write(to: src.appendingPathComponent("other.blob.hex"), atomically: true, encoding: .utf8)

        // Station adopts that authority (what Import Existing Authority does), including the sequence floor from sequence.txt.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("station-import-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir); try? FileManager.default.removeItem(at: src) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: src.appendingPathComponent("authority.key"), to: dir.appendingPathComponent("authority.key"))
        try FileManager.default.copyItem(at: src.appendingPathComponent("workspace.hex"), to: dir.appendingPathComponent("workspace.hex"))
        try "5".write(to: dir.appendingPathComponent("sequence.floor"), atomically: true, encoding: .utf8)
        let engine = try StationEngine.open(dir: dir)
        XCTAssertEqual(engine.workspaceID, ws); XCTAssertEqual(engine.stationID, authority.deviceID)

        XCTAssertNil(engine.node.trust?.members[phone.deviceID], "unknown before import")
        let r = engine.importEnrollments(fromFolder: src)
        XCTAssertEqual(r.imported, 1); XCTAssertEqual(r.skipped, 1, "blob for another workspace is skipped")
        XCTAssertTrue(engine.node.trust!.isActive(phone.deviceID))
        // the device can now authenticate to the API without any further step
        let header = try StationClientAuth.header(identity: phone, method: "GET", target: "/v1/records", body: Data())
        XCTAssertNoThrow(try engine.authenticate(method: "GET", target: "/v1/records", header: header, body: Data()))
        // new enrollments after the import do not collide with numbers the old tool already used
        let id2 = DeviceIdentity.generate()
        XCTAssertNoThrow(try engine.enroll(coseKeyHex: id2.coseKey.encoded.hexString))
    }
}

final class TextLocationTests: XCTestCase {
    func testParsesLocationLineAppendedByPhones() {
        let p = RL1.embeddedLocation(in: "Please run\nLocation: 37.77490, -122.41940")
        XCTAssertEqual(p?.lat, 37.77490); XCTAssertEqual(p?.lon, -122.41940)
        XCTAssertEqual(RL1.embeddedLocation(in: "Location:43,-79")?.lat, 43)
        XCTAssertNil(RL1.embeddedLocation(in: "Location: 200, 10"), "impossible latitude")
        XCTAssertNil(RL1.embeddedLocation(in: "Location: 0, 0"), "0,0 is a missing fix, not a place")
        XCTAssertNil(RL1.embeddedLocation(in: "no position here"))
    }

    func testAlertWithTextLocationReachesTheMapAndOldRowsAreBackfilled() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("station-loc-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let engine = try StationEngine.open(dir: dir)
        let id = DeviceIdentity.generate()
        let blob = try ProvisioningBlob(encoded: Data(hexString: try engine.enroll(coseKeyHex: id.coseKey.encoded.hexString))!)
        let cose = try COSE.parse(blob.credentialCOSE)
        let node = RelayNode(identity: id, store: try ObjectStore(path: dir.appendingPathComponent("c.db").path))
        try node.provision(workspaceID: blob.workspaceID, authorityKeys: [blob.authorityKey], credentialRecord: SignedObject.record(objectID: Hash.sha256(cose.payload), cose: cose.encoded), currentEpoch: blob.workspaceEpoch)
        let alert = try node.createMessage("RL1|A|1796615925|Hello\nLocation: 37.77490, -122.41940").transferRecord
        engine.ingest(records: [alert], via: "http", remote: "test")
        XCTAssertEqual(engine.mapPoints().filter { $0.kind == .helpRequest }.count, 1)

        // Simulate a row stored by an older build (no coordinates), then reopen: the backfill must recover it.
        _ = try engine.db.exec("UPDATE feed SET lat=NULL, lon=NULL")
        XCTAssertEqual(engine.mapPoints().filter { $0.kind == .helpRequest }.count, 0)
        let reopened = try StationEngine.open(dir: dir)
        let pts = reopened.mapPoints().filter { $0.kind == .helpRequest }
        XCTAssertEqual(pts.count, 1); XCTAssertEqual(pts[0].lat, 37.77490)
    }
}

final class MessagingTests: XCTestCase {
    var dir: URL!
    var engine: StationEngine!
    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("station-msg-\(UUID().uuidString)")
        engine = try StationEngine.open(dir: dir)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    struct Dev { let id: DeviceIdentity; let node: RelayNode }
    func enrolled(roles: UInt32) throws -> Dev {
        let id = DeviceIdentity.generate()
        let blob = try ProvisioningBlob(encoded: Data(hexString: try engine.enroll(coseKeyHex: id.coseKey.encoded.hexString, roles: roles))!)
        let cose = try COSE.parse(blob.credentialCOSE)
        let node = RelayNode(identity: id, store: try ObjectStore(path: dir.appendingPathComponent("c-\(UUID().uuidString).db").path))
        try node.provision(workspaceID: blob.workspaceID, authorityKeys: [blob.authorityKey], credentialRecord: SignedObject.record(objectID: Hash.sha256(cose.payload), cose: cose.encoded), currentEpoch: blob.workspaceEpoch)
        return Dev(id: id, node: node)
    }
    func pulled(_ d: Dev) -> Set<Data> { Set(engine.feed(after: 0, limit: 500, for: d.id.deviceID).items.map(\.objectID)) }

    func testStationSendsOfficialAlertAndBroadcastToEveryone() throws {
        let a = try enrolled(roles: 0x13), b = try enrolled(roles: 0x13)
        let alert = try engine.send(kind: .alert, text: "Evacuate zone 3")
        let bc = try engine.send(kind: .broadcast, text: "Water at north gate")
        XCTAssertTrue(pulled(a).isSuperset(of: [alert, bc])); XCTAssertTrue(pulled(b).isSuperset(of: [alert, bc]))
        // The phone can verify it and sees it as official: signed by the authority.
        let rec = engine.rawRecord(objectID: alert)!
        let got = try a.node.accept(record: rec, source: .imported)
        guard case .stored = got else { return XCTFail("phone must accept the station's alert") }
        let m = engine.messages().first { $0.objectID == alert }!
        XCTAssertEqual(m.kind, "alert"); XCTAssertEqual(m.text, "Evacuate zone 3"); XCTAssertEqual(m.origin, engine.stationID); XCTAssertNil(m.audience)
    }

    func testDirectMessageIsRestrictedToItsRecipient() throws {
        let a = try enrolled(roles: 0x13), b = try enrolled(roles: 0x13), admin = try enrolled(roles: 0x1B)
        let d = try engine.send(kind: .direct, text: "Go to shelter 2", recipient: a.id.deviceID)
        XCTAssertTrue(pulled(a).contains(d))
        XCTAssertFalse(pulled(b).contains(d), "another member must not receive a message addressed to someone else")
        XCTAssertTrue(pulled(admin).contains(d), "approver/admin devices may see everything")
        XCTAssertEqual(engine.messages().first { $0.objectID == d }?.audience, [a.id.deviceID])
        // survives restart (audience persisted, not re-derived from memory)
        let reopened = try StationEngine.open(dir: dir)
        XCTAssertFalse(reopened.feed(after: 0, limit: 500, for: b.id.deviceID).items.contains { $0.objectID == d })
    }

    func testMembersCannotReadOtherMembersHelpRequests() throws {
        let a = try enrolled(roles: 0x13), b = try enrolled(roles: 0x13)
        let help = try a.node.createMessage("RL1|H|1700000000|need=medical;people=1;note=help", audience: [engine.stationID]).transferRecord
        engine.ingest(records: [help], via: "http", remote: "test")
        let id = try SignedObject.parse(transferRecord: help, keyResolver: a.node.keyResolver).objectID
        XCTAssertFalse(pulled(b).contains(id), "a help request addressed to admins must not leak to other members")
        XCTAssertTrue(pulled(a).contains(id), "the sender keeps its own record")
        XCTAssertTrue(engine.feed(after: 0, limit: 500).items.contains { $0.objectID == id }, "the station itself sees everything")
    }

    func testLatestMessagePerDeviceAndMessageList() throws {
        let a = try enrolled(roles: 0x13), b = try enrolled(roles: 0x13)
        engine.ingest(records: [try a.node.createMessage("RL1|B|1|first").transferRecord, try a.node.createMessage("RL1|A|2|second").transferRecord, try b.node.createMessage("RL1|B|3|other").transferRecord], via: "http", remote: "t")
        let nodes = engine.nodes()
        XCTAssertEqual(nodes.first { $0.deviceID == a.id.deviceID }?.lastMessage, "second")
        XCTAssertEqual(nodes.first { $0.deviceID == b.id.deviceID }?.lastMessage, "other")
        XCTAssertEqual(engine.messages(from: a.id.deviceID).map(\.text), ["second", "first"], "newest first, only that device")
    }

    func testSendValidation() throws {
        XCTAssertThrowsError(try engine.send(kind: .alert, text: "   "))
        XCTAssertThrowsError(try engine.send(kind: .alert, text: String(repeating: "a", count: 801)))
        XCTAssertThrowsError(try engine.send(kind: .direct, text: "hi"))
        let id = try engine.send(kind: .broadcast, text: "caf\u{e9} \u{2014} ok")
        XCTAssertEqual(engine.messages().first { $0.objectID == id }?.text, "caf? ? ok", "non-ASCII is replaced, never sent as-is")
    }
}
