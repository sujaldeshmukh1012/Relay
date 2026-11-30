import Foundation
import RelayProtocol
import RelayProsp

/// Built-in demo contract V = A AND B AND (C OR D) for a shelter-readiness question.
/// Predicate IDs 1..4 are workspace-defined (PROTOCOL_CONSTANTS section 13) and are only meaningful with this contract.
public enum DemoContract {
    public static let entity = Hash.sha256(Data("relay-demo/entity/shelter-1".utf8))
    public static let scopeID = Hash.sha256(Data("relay-demo/scope/shelter-readiness".utf8))
    public static let predShelterCapacity: UInt32 = 1
    public static let predWater: UInt32 = 2
    public static let predGenerator: UInt32 = 3
    public static let predAlternatePower: UInt32 = 4
    public static let minCapacity: Int64 = 50

    public static let predicateNames: [UInt32: String] = [1: "shelter capacity (people)", 2: "water available", 3: "generator operational", 4: "alternate power available"]

    public static var scope: Scope { Scope(id: scopeID, entityIDs: [entity]) }

    public static func make() -> Contract {
        let sel = { (p: UInt32) in Selector(entity: entity, predicate: p) }
        let a = Expr.compare(.ge, .selector(sel(predShelterCapacity)), .literal(.int(minCapacity), unit: UnitID.count))
        let b = Expr.compare(.eq, .selector(sel(predWater)), .literal(.bool(true), unit: UnitID.boolean))
        let c = Expr.compare(.eq, .selector(sel(predGenerator)), .literal(.bool(true), unit: UnitID.boolean))
        let d = Expr.compare(.eq, .selector(sel(predAlternatePower)), .literal(.bool(true), unit: UnitID.boolean))
        let v = Expr.and([a, b, Expr.or([c, d])])
        return Contract(question: "Is shelter-1 ready: capacity >= 50, water, and generator or alternate power?", scope: scope, expression: v,
                        sourceRules: [predShelterCapacity, predWater, predGenerator, predAlternatePower].map { SourceRule(predicate: $0, role: Roles.evidenceAuthority) })
    }

    public static func leafNames(_ c: Contract) -> [Data: String] {
        var m: [Data: String] = [:]
        for n in c.expression.flatten() {
            let e = n.expr
            if e.op?.isComparison == true, let s = e.selectorsUsed.first { m[e.nodeID] = predicateNames[s.predicate] ?? "predicate \(s.predicate)" }
            else if e.op == .and { m[e.nodeID] = "A AND B AND (C OR D)" }
            else if e.op == .or { m[e.nodeID] = "C OR D" }
        }
        return m
    }
}
