import Foundation
import SQLite3

/// Minimal wrapper over the system SQLite3 C API.
final class SQLiteDB {
    enum Value { case int(Int64), blob(Data), text(String), null }
    struct DBError: Error, CustomStringConvertible { let code: Int32; let message: String; var description: String { "sqlite \(code): \(message)" } }

    private var db: OpaquePointer?
    private let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    init(path: String) throws {
        guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK else {
            let m = db.map { String(cString: sqlite3_errmsg($0)) } ?? "open failed"
            throw DBError(code: -1, message: m)
        }
        sqlite3_busy_timeout(db, 3000)
    }
    deinit { sqlite3_close(db) }

    func exec(_ sql: String, _ binds: [Value] = []) throws {
        _ = try query(sql, binds)
    }

    @discardableResult
    func query(_ sql: String, _ binds: [Value] = []) throws -> [[Value]] {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw err() }
        defer { sqlite3_finalize(stmt) }
        for (i, b) in binds.enumerated() {
            let idx = Int32(i + 1)
            switch b {
            case .int(let v): sqlite3_bind_int64(stmt, idx, v)
            case .blob(let d): _ = d.withUnsafeBytes { sqlite3_bind_blob(stmt, idx, $0.baseAddress ?? UnsafeRawPointer(bitPattern: 1), Int32(d.count), transient) }
            case .text(let s): sqlite3_bind_text(stmt, idx, s, -1, transient)
            case .null: sqlite3_bind_null(stmt, idx)
            }
        }
        var rows: [[Value]] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                var row: [Value] = []
                for c in 0..<sqlite3_column_count(stmt) {
                    switch sqlite3_column_type(stmt, c) {
                    case SQLITE_INTEGER: row.append(.int(sqlite3_column_int64(stmt, c)))
                    case SQLITE_BLOB:
                        let n = Int(sqlite3_column_bytes(stmt, c))
                        if n == 0 { row.append(.blob(Data())) } else { row.append(.blob(Data(bytes: sqlite3_column_blob(stmt, c), count: n))) }
                    case SQLITE_TEXT: row.append(.text(String(cString: sqlite3_column_text(stmt, c))))
                    default: row.append(.null)
                    }
                }
                rows.append(row)
            } else if rc == SQLITE_DONE { break } else { throw err() }
        }
        return rows
    }

    var changes: Int { Int(sqlite3_changes(db)) }
    private func err() -> DBError { DBError(code: sqlite3_errcode(db), message: String(cString: sqlite3_errmsg(db))) }
}

extension SQLiteDB.Value {
    var int64: Int64? { if case .int(let v) = self { return v }; return nil }
    var data: Data? { if case .blob(let v) = self { return v }; return nil }
    var string: String? { if case .text(let v) = self { return v }; return nil }
}
