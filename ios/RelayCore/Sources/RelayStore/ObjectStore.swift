import Foundation
import RelayProtocol
import RelayFabric

public enum ObjectStatus: Int, Sendable { case complete = 0, incomplete = 1, quarantined = 2 }

public enum StoreFaultPoint: String, CaseIterable, Sendable {
    case beforeBegin, afterObjectRow, afterDedupeIndex, afterDependencyIndexes, beforeCommit, afterCommit
}

public struct StoredObjectInfo: Sendable {
    public let id: Data, type: UInt16, origin: Data, workspace: Data, sequence: UInt64, size: Int
    public let status: ObjectStatus, isProtected: Bool, receivedMs: UInt64
    public let expires: Epoch?, audience: [Data]?
}

public struct StorageHealth: Sendable {
    public let usedBytes: Int, maxBytes: Int, objectCount: Int, partialCount: Int
    public var constrained: Bool { Double(usedBytes) > 0.9 * Double(maxBytes) }
}

public enum CommitResult: Sendable { case stored, duplicate }

/// Durable transactional object store on SQLite (system sqlite3, journal WAL, synchronous=FULL).
/// The acceptance transaction writes object bytes, dedupe/sequence index and dependency index in ONE transaction;
/// callers emit DURABLY_STORED ACK only after `commit` returns.
public final class ObjectStore: @unchecked Sendable {
    private let db: SQLiteDB
    private let lock = NSRecursiveLock()
    public let maxBytes: Int
    /// Test hook: throw to simulate a crash at that step (transaction rolls back for pre-commit points).
    public var faultHook: ((StoreFaultPoint) throws -> Void)?

    public init(path: String, maxBytes: Int = 16 * 1024 * 1024) throws {
        db = try SQLiteDB(path: path)
        self.maxBytes = maxBytes
        try db.exec("PRAGMA journal_mode=WAL")
        try db.exec("PRAGMA synchronous=FULL")
        try db.exec("PRAGMA foreign_keys=ON")
        try db.exec("""
        CREATE TABLE IF NOT EXISTS objects(id BLOB PRIMARY KEY, type INTEGER NOT NULL, origin BLOB NOT NULL, workspace BLOB NOT NULL,
          seq INTEGER NOT NULL, record BLOB NOT NULL, size INTEGER NOT NULL, priority INTEGER NOT NULL, expires_kind INTEGER,
          expires_value INTEGER, status INTEGER NOT NULL, protected INTEGER NOT NULL, received_ms INTEGER NOT NULL, audience BLOB, hops INTEGER NOT NULL DEFAULT 0)
        """)
        try db.exec("CREATE TABLE IF NOT EXISTS seq_index(origin BLOB NOT NULL, workspace BLOB NOT NULL, seq INTEGER NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY(origin,workspace,seq))")
        try db.exec("CREATE TABLE IF NOT EXISTS deps(object_id BLOB NOT NULL, dep_id BLOB NOT NULL, PRIMARY KEY(object_id,dep_id))")
        try db.exec("CREATE INDEX IF NOT EXISTS deps_by_dep ON deps(dep_id)")
        try db.exec("CREATE TABLE IF NOT EXISTS routes(object_id BLOB NOT NULL, peer BLOB NOT NULL, state INTEGER NOT NULL, updated_ms INTEGER NOT NULL, PRIMARY KEY(object_id,peer))")
        try db.exec("CREATE TABLE IF NOT EXISTS partial(object_id BLOB PRIMARY KEY, total INTEGER NOT NULL, bytes BLOB NOT NULL, updated_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL)")
        try db.exec("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL)")
        try db.exec("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)")
    }

    private func sync<T>(_ f: () throws -> T) rethrows -> T { lock.lock(); defer { lock.unlock() }; return try f() }
    private func i64(_ u: UInt64) -> Int64 { Int64(bitPattern: u) }

    // MARK: acceptance transaction

    /// Atomically commit a verified object. Throws RelayError(1105) on same (origin,workspace,sequence) with a
    /// different object ID, (1204) when storage is exhausted and nothing may be evicted.
    @discardableResult
    public func commit(_ obj: SignedObject, status: ObjectStatus = .complete, dependencies: [Data] = [], isProtected: Bool = false,
                       priority: UInt8 = 128, nowMs: UInt64) throws -> CommitResult {
        try sync {
            if try containsLocked(obj.objectID) { return .duplicate }
            try ensureSpace(for: obj.transferRecord.count, nowMs: nowMs)
            try faultHook?(.beforeBegin)
            try db.exec("BEGIN IMMEDIATE")
            do {
                // Step 1: immutable bytes
                let exp = obj.envelope.expires
                try db.exec("INSERT INTO objects(id,type,origin,workspace,seq,record,size,priority,expires_kind,expires_value,status,protected,received_ms,audience) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            [.blob(obj.objectID), .int(Int64(obj.messageType)), .blob(obj.origin), .blob(obj.envelope.workspaceID), .int(i64(obj.envelope.sequence)),
                             .blob(obj.transferRecord), .int(Int64(obj.transferRecord.count)), .int(Int64(priority)),
                             exp.map { .int(Int64($0.kind)) } ?? .null, exp.map { .int(i64($0.value)) } ?? .null,
                             .int(Int64(status.rawValue)), .int(isProtected ? 1 : 0), .int(Int64(nowMs)),
                             obj.envelope.audience.map { .blob($0.reduce(Data()) { $0 + $1 }) } ?? .null])
                try faultHook?(.afterObjectRow)
                // Step 2: dedupe + sequence index (rollback/equivocation detection)
                if !(obj.type?.isSessionControl ?? false) {
                    let existing = try db.query("SELECT object_id FROM seq_index WHERE origin=? AND workspace=? AND seq=?",
                                                [.blob(obj.origin), .blob(obj.envelope.workspaceID), .int(i64(obj.envelope.sequence))])
                    if let e = existing.first?[0].data, e != obj.objectID {
                        throw RelayError(.replayOrSequenceRollback, "sequence reuse with different object id")
                    }
                    try db.exec("INSERT OR IGNORE INTO seq_index(origin,workspace,seq,object_id) VALUES(?,?,?,?)",
                                [.blob(obj.origin), .blob(obj.envelope.workspaceID), .int(i64(obj.envelope.sequence)), .blob(obj.objectID)])
                }
                try faultHook?(.afterDedupeIndex)
                // Step 3: dependency + outbound-routing indexes
                for d in Set(dependencies) { try db.exec("INSERT OR IGNORE INTO deps(object_id,dep_id) VALUES(?,?)", [.blob(obj.objectID), .blob(d)]) }
                try faultHook?(.afterDependencyIndexes)
                try faultHook?(.beforeCommit)
                // Step 4: commit
                try db.exec("COMMIT")
            } catch {
                try? db.exec("ROLLBACK")
                if let e = error as? RelayError, e.code == .replayOrSequenceRollback { try? auditLocked("rollback", "seq reuse origin=\(obj.origin.hex.prefix(8)) id=\(obj.objectID.hex.prefix(8))", nowMs) }
                throw error
            }
            try faultHook?(.afterCommit)
            return .stored
        }
    }

    /// PROTOCOL_CONSTANTS 14.4: an object whose origin key is not yet known cannot be verified, but is retained as incomplete.
    /// Stored as-is (status incomplete, never inventoried); promoted/quarantined once the authorizing update arrives.
    public func commitUnverified(objectID: Data, type: UInt16, origin: Data, workspace: Data, sequence: UInt64, record: Data,
                                 expires: Epoch?, audience: [Data]?, dependencies: [Data], nowMs: UInt64) throws {
        try sync {
            if try containsLocked(objectID) { return }
            try ensureSpace(for: record.count, nowMs: nowMs)
            try db.exec("BEGIN IMMEDIATE")
            do {
                try db.exec("INSERT INTO objects(id,type,origin,workspace,seq,record,size,priority,expires_kind,expires_value,status,protected,received_ms,audience) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            [.blob(objectID), .int(Int64(type)), .blob(origin), .blob(workspace), .int(i64(sequence)), .blob(record), .int(Int64(record.count)), .int(128),
                             expires.map { .int(Int64($0.kind)) } ?? .null, expires.map { .int(i64($0.value)) } ?? .null, .int(Int64(ObjectStatus.incomplete.rawValue)), .int(1), .int(Int64(nowMs)),
                             audience.map { .blob($0.reduce(Data()) { $0 + $1 }) } ?? .null])
                for d in Set(dependencies) { try db.exec("INSERT OR IGNORE INTO deps(object_id,dep_id) VALUES(?,?)", [.blob(objectID), .blob(d)]) }
                try db.exec("COMMIT")
            } catch { try? db.exec("ROLLBACK"); throw error }
        }
    }

    /// Add the dedupe/sequence index entry for an object that has just been verified (1105 on a different ID for the same tuple).
    public func registerSequence(_ obj: SignedObject) throws {
        try sync {
            if let e = try db.query("SELECT object_id FROM seq_index WHERE origin=? AND workspace=? AND seq=?", [.blob(obj.origin), .blob(obj.envelope.workspaceID), .int(i64(obj.envelope.sequence))]).first?[0].data, e != obj.objectID {
                throw RelayError(.replayOrSequenceRollback, "sequence reuse with different object id")
            }
            try db.exec("INSERT OR IGNORE INTO seq_index(origin,workspace,seq,object_id) VALUES(?,?,?,?)", [.blob(obj.origin), .blob(obj.envelope.workspaceID), .int(i64(obj.envelope.sequence)), .blob(obj.objectID)])
        }
    }

    public func delete(_ id: Data) { sync { _ = try? db.exec("DELETE FROM objects WHERE id=?", [.blob(id)]); _ = try? db.exec("DELETE FROM deps WHERE object_id=?", [.blob(id)]) } }

    // MARK: reads

    private func containsLocked(_ id: Data) throws -> Bool { try !db.query("SELECT 1 FROM objects WHERE id=?", [.blob(id)]).isEmpty }
    public func contains(_ id: Data) -> Bool { sync { (try? containsLocked(id)) ?? false } }

    public func record(for id: Data) -> Data? { sync { (try? db.query("SELECT record FROM objects WHERE id=?", [.blob(id)]))?.first?[0].data } }

    private func info(_ r: [SQLiteDB.Value]) -> StoredObjectInfo {
        var exp: Epoch? = nil
        if let k = r[8].int64, let v = r[9].int64 { exp = Epoch(rawKind: UInt8(k), value: UInt64(bitPattern: v), uncertainty: 0) }
        var aud: [Data]? = nil
        if let a = r[13].data, !a.isEmpty { aud = stride(from: 0, to: a.count, by: 32).map { a.subdata(in: $0..<($0 + 32)) } }
        return StoredObjectInfo(id: r[0].data!, type: UInt16(r[1].int64!), origin: r[2].data!, workspace: r[3].data!, sequence: UInt64(bitPattern: r[4].int64!),
                                size: Int(r[6].int64!), status: ObjectStatus(rawValue: Int(r[10].int64!)) ?? .complete, isProtected: r[11].int64 == 1,
                                receivedMs: UInt64(r[12].int64!), expires: exp, audience: aud)
    }
    private static let cols = "id,type,origin,workspace,seq,record,size,priority,expires_kind,expires_value,status,protected,received_ms,audience"

    public func infos(ofType t: UInt16? = nil) -> [StoredObjectInfo] {
        sync {
            let rows = (try? db.query("SELECT \(Self.cols) FROM objects" + (t != nil ? " WHERE type=?" : "") + " ORDER BY id", t.map { [.int(Int64($0))] } ?? [])) ?? []
            return rows.map(info)
        }
    }
    public func info(id: Data) -> StoredObjectInfo? {
        sync { (try? db.query("SELECT \(Self.cols) FROM objects WHERE id=?", [.blob(id)]))?.first.map(info) }
    }
    public func records(ofType t: UInt16) -> [Data] {
        sync { ((try? db.query("SELECT record FROM objects WHERE type=? ORDER BY id", [.int(Int64(t))])) ?? []).compactMap { $0[0].data } }
    }
    public func dependents(of id: Data) -> [Data] {
        sync { ((try? db.query("SELECT object_id FROM deps WHERE dep_id=? ORDER BY object_id", [.blob(id)])) ?? []).compactMap { $0[0].data } }
    }
    public func dependencies(of id: Data) -> [Data] {
        sync { ((try? db.query("SELECT dep_id FROM deps WHERE object_id=? ORDER BY dep_id", [.blob(id)])) ?? []).compactMap { $0[0].data } }
    }
    public func sequenceIndexEntry(origin: Data, workspace: Data, sequence: UInt64) -> Data? {
        sync { (try? db.query("SELECT object_id FROM seq_index WHERE origin=? AND workspace=? AND seq=?", [.blob(origin), .blob(workspace), .int(i64(sequence))]))?.first?[0].data }
    }

    /// Entries offered in INVENTORY: complete, unexpired objects of durable types. Policy filter applied by caller.
    /// `workspace`: when set, only objects of that workspace are offered (an inventory is scoped to the session's workspace).
    public func inventory(types: Set<UInt16>? = nil, nowEpoch: UInt64?, workspace: Data? = nil) -> [InventoryEntry] {
        infos().filter { i in
            if let w = workspace, i.workspace != w { return false }
            guard i.status == .complete, !(MessageType(rawValue: i.type)?.isSessionControl ?? true) else { return false }
            if let t = types, !t.contains(i.type) { return false }
            if let e = i.expires, e.kind == EpochKind.workspaceEpoch.rawValue, let n = nowEpoch, n > e.value { return false }
            return true
        }.map { InventoryEntry(id: $0.id, type: $0.type, size: UInt32($0.size), priority: 128, expires: $0.expires) }
    }

    public func setStatus(_ id: Data, _ s: ObjectStatus) { sync { _ = try? db.exec("UPDATE objects SET status=? WHERE id=?", [.int(Int64(s.rawValue)), .blob(id)]) } }
    public func setProtected(_ id: Data, _ p: Bool) { sync { _ = try? db.exec("UPDATE objects SET protected=? WHERE id=?", [.int(p ? 1 : 0), .blob(id)]) } }

    // MARK: sequences (origin-side durable allocation)

    /// Transactionally allocate the next durable sequence for (origin, workspace). Never reused, even after a crash.
    public func allocateSequence(workspace: Data, origin: Data) throws -> UInt64 {
        try sync {
            let key = "seq/\(workspace.hex)/\(origin.hex)"
            try db.exec("BEGIN IMMEDIATE")
            do {
                let cur = try db.query("SELECT value FROM meta WHERE key=?", [.text(key)]).first?[0].data
                let next = cur.map { $0.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } + 1 } ?? 1
                // sequence 0 is reserved for session-control HELLO; durable objects start at 1
                var be = Data(); for s in stride(from: 56, through: 0, by: -8) { be.append(UInt8((next >> UInt64(s)) & 0xff)) }
                try db.exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [.text(key), .blob(be)])
                try db.exec("COMMIT")
                return next
            } catch { try? db.exec("ROLLBACK"); throw error }
        }
    }

    // MARK: transfer state

    public func setTransferState(object: Data, peer: Data, state: TransferState, nowMs: UInt64) {
        sync {
            // never move backwards from destination-acked
            let cur = (try? db.query("SELECT state FROM routes WHERE object_id=? AND peer=?", [.blob(object), .blob(peer)]))?.first?[0].int64
            if let c = cur, c == Int64(TransferState.destinationAcked.rawValue), state != .destinationAcked { return }
            _ = try? db.exec("INSERT INTO routes(object_id,peer,state,updated_ms) VALUES(?,?,?,?) ON CONFLICT(object_id,peer) DO UPDATE SET state=excluded.state, updated_ms=excluded.updated_ms",
                             [.blob(object), .blob(peer), .int(Int64(state.rawValue)), .int(Int64(nowMs))])
        }
    }
    public func transferStates() -> [(object: Data, peer: Data, state: TransferState)] {
        sync { ((try? db.query("SELECT object_id,peer,state FROM routes ORDER BY updated_ms DESC")) ?? []).compactMap { r in
            guard let o = r[0].data, let p = r[1].data, let s = r[2].int64, let st = TransferState(rawValue: UInt8(s)) else { return nil }
            return (o, p, st) } }
    }
    public func transferState(object: Data, peer: Data) -> TransferState? {
        sync { (try? db.query("SELECT state FROM routes WHERE object_id=? AND peer=?", [.blob(object), .blob(peer)]))?.first?[0].int64.flatMap { TransferState(rawValue: UInt8($0)) } }
    }

    // MARK: partial-transfer journal (resume offsets name durable bytes)

    public static let partialRetentionMs: UInt64 = 24 * 3600 * 1000

    public func checkpointPartial(objectID: Data, total: Int, prefix: Data, nowMs: UInt64, objectExpiryMs: UInt64? = nil) throws {
        try sync {
            let expires = min(nowMs + Self.partialRetentionMs, objectExpiryMs ?? UInt64.max)
            try ensureSpace(for: prefix.count, nowMs: nowMs, ignoringPartial: objectID)
            try db.exec("INSERT INTO partial(object_id,total,bytes,updated_ms,expires_ms) VALUES(?,?,?,?,?) ON CONFLICT(object_id) DO UPDATE SET total=excluded.total, bytes=excluded.bytes, updated_ms=excluded.updated_ms, expires_ms=excluded.expires_ms",
                        [.blob(objectID), .int(Int64(total)), .blob(prefix), .int(Int64(nowMs)), .int(Int64(expires))])
        }
    }
    public func loadPartial(objectID: Data, nowMs: UInt64) -> (total: Int, prefix: Data)? {
        sync {
            guard let r = (try? db.query("SELECT total,bytes,expires_ms FROM partial WHERE object_id=?", [.blob(objectID)]))?.first,
                  let t = r[0].int64, let b = r[1].data, let e = r[2].int64 else { return nil }
            if UInt64(e) <= nowMs { _ = try? db.exec("DELETE FROM partial WHERE object_id=?", [.blob(objectID)]); return nil } // expiry: next request offset is zero
            return (Int(t), b)
        }
    }
    public func discardPartial(objectID: Data) { sync { _ = try? db.exec("DELETE FROM partial WHERE object_id=?", [.blob(objectID)]) } }
    public func expirePartials(nowMs: UInt64) -> Int { sync { _ = try? db.exec("DELETE FROM partial WHERE expires_ms<=?", [.int(Int64(nowMs))]); return db.changes } }
    public func partialIDs() -> [Data] { sync { ((try? db.query("SELECT object_id FROM partial ORDER BY object_id")) ?? []).compactMap { $0[0].data } } }

    // MARK: bounded storage / eviction

    public func health() -> StorageHealth {
        sync {
            let used = (try? db.query("SELECT COALESCE(SUM(size),0) FROM objects"))?.first?[0].int64 ?? 0
            let part = (try? db.query("SELECT COALESCE(SUM(LENGTH(bytes)),0), COUNT(*) FROM partial"))?.first
            let n = (try? db.query("SELECT COUNT(*) FROM objects"))?.first?[0].int64 ?? 0
            return StorageHealth(usedBytes: Int(used) + Int(part?[0].int64 ?? 0), maxBytes: maxBytes, objectCount: Int(n), partialCount: Int(part?[1].int64 ?? 0))
        }
    }

    /// Eviction order (spec/02 section 6): expired non-audit; destination-acked replicated; low-priority replicated; general messages.
    /// Active contract dependencies, trust state, keys, invalidations and sole-copy evidence are protected and never evicted here.
    private func ensureSpace(for bytes: Int, nowMs: UInt64, ignoringPartial: Data? = nil) throws {
        func used() -> Int { health().usedBytes }
        if used() + bytes <= maxBytes { return }
        let msg = MessageType.message.rawValue
        // 1: expired partials
        _ = try? db.exec("DELETE FROM partial WHERE expires_ms<=?", [.int(Int64(nowMs))])
        if used() + bytes <= maxBytes { return }
        // 2: destination-acknowledged general messages
        for id in ((try? db.query("SELECT o.id FROM objects o JOIN routes r ON r.object_id=o.id WHERE o.protected=0 AND o.type=? AND r.state=? ORDER BY o.received_ms", [.int(Int64(msg)), .int(Int64(TransferState.destinationAcked.rawValue))])) ?? []).compactMap({ $0[0].data }) {
            try evict(id, reason: "destination-acked message", nowMs); if used() + bytes <= maxBytes { return }
        }
        // 3: relay-acked (replicated) general messages
        for id in ((try? db.query("SELECT o.id FROM objects o JOIN routes r ON r.object_id=o.id WHERE o.protected=0 AND o.type=? AND r.state IN (?,?) ORDER BY o.received_ms", [.int(Int64(msg)), .int(Int64(TransferState.durablyAckedRelay.rawValue)), .int(Int64(TransferState.forwarded.rawValue))])) ?? []).compactMap({ $0[0].data }) {
            try evict(id, reason: "replicated message", nowMs); if used() + bytes <= maxBytes { return }
        }
        throw RelayError(.insufficientStorage, "need \(bytes) bytes, \(maxBytes - used()) free; protected data is never evicted")
    }

    /// Evict expired, unprotected objects (WORKSPACE_EPOCH only). Returns evicted IDs.
    @discardableResult public func evictExpired(workspaceEpoch: UInt64, nowMs: UInt64) -> [Data] {
        sync {
            let ids = ((try? db.query("SELECT id FROM objects WHERE protected=0 AND expires_kind=? AND expires_value<?", [.int(Int64(EpochKind.workspaceEpoch.rawValue)), .int(Int64(workspaceEpoch))])) ?? []).compactMap { $0[0].data }
            for id in ids { try? evict(id, reason: "expired", nowMs) }
            return ids
        }
    }

    private func evict(_ id: Data, reason: String, _ nowMs: UInt64) throws {
        try db.exec("DELETE FROM objects WHERE id=?", [.blob(id)])
        try db.exec("DELETE FROM deps WHERE object_id=?", [.blob(id)])
        try auditLocked("evict", "\(id.hex.prefix(8)) \(reason)", nowMs)
        // seq_index entry is retained so a replay with a different id is still detected
    }

    // MARK: audit / meta

    private func auditLocked(_ kind: String, _ detail: String, _ nowMs: UInt64) throws {
        try db.exec("INSERT INTO audit(at_ms,kind,detail) VALUES(?,?,?)", [.int(Int64(nowMs)), .text(kind), .text(detail)])
    }
    public func audit(_ kind: String, _ detail: String, nowMs: UInt64) { sync { try? auditLocked(kind, detail, nowMs) } }
    public func auditLog(limit: Int = 100) -> [(atMs: UInt64, kind: String, detail: String)] {
        sync { ((try? db.query("SELECT at_ms,kind,detail FROM audit ORDER BY id DESC LIMIT ?", [.int(Int64(limit))])) ?? []).compactMap { r in
            guard let a = r[0].int64, let k = r[1].string, let d = r[2].string else { return nil }; return (UInt64(a), k, d) } }
    }
    public func setMeta(_ key: String, _ value: Data) throws {
        try sync { try db.exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [.text(key), .blob(value)]) }
    }
    public func meta(_ key: String) -> Data? { sync { (try? db.query("SELECT value FROM meta WHERE key=?", [.text(key)]))?.first?[0].data } }

    /// Integrity self-check used by InfrastructureManager at startup.
    public func integrityCheck() -> Bool { sync { (try? db.query("PRAGMA integrity_check"))?.first?[0].string == "ok" } }
}
