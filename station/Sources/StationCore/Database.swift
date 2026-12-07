import Foundation
import SQLite3

public enum DBValue: Sendable {
    case null, int(Int64), double(Double), text(String), blob(Data)
    public var int: Int64? { if case .int(let v) = self { return v }; return nil }
    public var double: Double? { switch self { case .double(let v): return v; case .int(let v): return Double(v); default: return nil } }
    public var text: String? { if case .text(let v) = self { return v }; return nil }
    public var blob: Data? { if case .blob(let v) = self { return v }; return nil }
}

struct DBError: Error, CustomStringConvertible { let description: String }

/// Thin serialised wrapper over the system SQLite (WAL, synchronous=FULL: station data is the research record).
final class Database: @unchecked Sendable {
    private var db: OpaquePointer?
    private let lock = NSRecursiveLock()

    init(path: String) throws {
        guard sqlite3_open(path, &db) == SQLITE_OK else { throw DBError(description: "open \(path)") }
        try exec("PRAGMA journal_mode=WAL"); try exec("PRAGMA synchronous=FULL")
    }
    deinit { sqlite3_close(db) }

    var lastInsertID: Int64 { lock.withLock { sqlite3_last_insert_rowid(db) } }

    @discardableResult
    func exec(_ sql: String, _ args: [DBValue] = []) throws -> Int {
        try lock.withLock {
            var st: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &st, nil) == SQLITE_OK else { throw DBError(description: String(cString: sqlite3_errmsg(db))) }
            defer { sqlite3_finalize(st) }
            try bind(st, args)
            var rc = sqlite3_step(st)
            while rc == SQLITE_ROW { rc = sqlite3_step(st) }
            guard rc == SQLITE_DONE else { throw DBError(description: String(cString: sqlite3_errmsg(db))) }
            return Int(sqlite3_changes(db))
        }
    }

    func query(_ sql: String, _ args: [DBValue] = []) throws -> [[DBValue]] {
        try lock.withLock {
            var st: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &st, nil) == SQLITE_OK else { throw DBError(description: String(cString: sqlite3_errmsg(db))) }
            defer { sqlite3_finalize(st) }
            try bind(st, args)
            var rows: [[DBValue]] = []
            while true {
                let rc = sqlite3_step(st)
                if rc == SQLITE_DONE { break }
                guard rc == SQLITE_ROW else { throw DBError(description: String(cString: sqlite3_errmsg(db))) }
                rows.append((0..<sqlite3_column_count(st)).map { i in
                    switch sqlite3_column_type(st, i) {
                    case SQLITE_INTEGER: return .int(sqlite3_column_int64(st, i))
                    case SQLITE_FLOAT: return .double(sqlite3_column_double(st, i))
                    case SQLITE_TEXT: return .text(String(cString: sqlite3_column_text(st, i)))
                    case SQLITE_BLOB:
                        let n = Int(sqlite3_column_bytes(st, i))
                        return .blob(n == 0 ? Data() : Data(bytes: sqlite3_column_blob(st, i), count: n))
                    default: return .null
                    }
                })
            }
            return rows
        }
    }

    private func bind(_ st: OpaquePointer?, _ args: [DBValue]) throws {
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (i, a) in args.enumerated() {
            let idx = Int32(i + 1)
            let rc: Int32
            switch a {
            case .null: rc = sqlite3_bind_null(st, idx)
            case .int(let v): rc = sqlite3_bind_int64(st, idx, v)
            case .double(let v): rc = sqlite3_bind_double(st, idx, v)
            case .text(let v): rc = sqlite3_bind_text(st, idx, v, -1, transient)
            case .blob(let v): rc = v.isEmpty ? sqlite3_bind_zeroblob(st, idx, 0) : v.withUnsafeBytes { sqlite3_bind_blob(st, idx, $0.baseAddress, Int32(v.count), transient) }
            }
            guard rc == SQLITE_OK else { throw DBError(description: "bind \(i)") }
        }
    }
}
