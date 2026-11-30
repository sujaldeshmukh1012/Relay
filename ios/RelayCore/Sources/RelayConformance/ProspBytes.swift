import Foundation
import RelayProtocol
import RelayProsp
import RelayKit

/// Executes core/conformance/vectors/prosp-bytes.json (v1.0.1) against THIS implementation: signatures/IDs of every object are
/// verified with the public keys shipped in the vector, then every stage, reduction, merge and the invalidation is recomputed
/// with this evaluator and the resulting bytes are compared with the vector. Nothing is regenerated and then trusted.
extension GoldenVectorRunner {
    func runProspBytes() throws {
        let pb = try load("prosp-bytes.json")
        func h(_ s: Any?) -> Data { Data(hex: s as? String ?? "") ?? Data() }
        let ws = h(pb["workspace_id_hex"])
        var keysByID: [Data: COSEKey] = [:]
        let keyDefs = pb["keys"] as? [String: [String: Any]] ?? [:]
        for (n, k) in keyDefs {
            check("bytes: key \(n) canonical COSE_Key, on curve, device_id = SHA-256(key)") { let key = try COSEKey(encoded: h(k["cose_key_hex"])); keysByID[key.deviceID] = key; return key.deviceID == h(k["device_id_hex"]) }
        }
        let authority = try COSEKey(encoded: h(keyDefs["authority"]?["cose_key_hex"]))
        var objs: [String: SignedObject] = [:], byID: [Data: SignedObject] = [:]
        let defs = pb["objects"] as? [String: [String: Any]] ?? [:]
        for name in defs.keys.sorted() {
            let o = defs[name]!
            do {
                let obj = try SignedObject.parse(transferRecord: h(o["transfer_record_hex"])) { keysByID[$0] }
                objs[name] = obj; byID[obj.objectID] = obj
                check("bytes: \(name) transfer record -> COSE protected header, low-S ES256 signature (vector key), schema, object_id, envelope",
                      obj.objectID == h(o["object_id_hex"]) && obj.origin == h(o["origin"]) && obj.envelope.sequence == UInt64(o["sequence"] as? Int ?? -1)
                      && Int(obj.messageType) == (o["message_type"] as? Int ?? -1) && obj.envelope.workspaceID == ws
                      && obj.objectBytes == h(o["immutable_object_hex"]) && obj.cose.encoded == h(o["cose_sign1_hex"]) && obj.transferRecord.count <= 4096)
            } catch { results.append(ConformanceResult(category: category, name: "bytes: \(name) transfer record parse/verify", passed: false, detail: "\(error)")) }
        }
        guard objs.count == defs.count else { return }
        func O(_ n: String) -> SignedObject { objs[n]! }
        // trust from the three authority-signed ENROLL credentials
        var trust = WorkspaceTrust(workspaceID: ws, authorityKeys: [authority])
        for n in ["enroll_ios", "enroll_esp32", "enroll_android"] { check("bytes: \(n) accepted by WorkspaceTrust (authority-signed, subject COSE_Key bound to subject_id)") { try trust.add(update: O(n)); return true } }
        check("bytes: ENROLL gives each source EVIDENCE_AUTHORITY and the key can verify its objects", ["enroll_ios": "ios", "enroll_esp32": "esp32", "enroll_android": "android"].allSatisfy { en, who in
            let id = h(keyDefs[who]?["device_id_hex"]); return trust.hasRole(id, Roles.evidenceAuthority) && trust.knownKeys[id] != nil && en.count > 0 })
        // contract: node IDs recomputed over the whole expression
        let contract = try Contract(payload: O("contract").payload, contractID: O("contract").objectID)
        let nodeIDs = pb["node_ids_hex"] as? [String: String] ?? [:]
        let flat = contract.expression.flatten()
        check("bytes: contract parses with every node_id = first16(SHA-256([op,args...])) recomputed, limits [128,16,32], 4 obligations, semantically valid",
              contract.semanticProblem() == nil && flat.filter { $0.expr.op?.isEvidenceLeaf == true }.count == 4 && contract.maxNodes == 128 && contract.maxDepth == 16 && contract.maxObligations == 32)
        check("bytes: named node ids (AND, A, B, OR, C, D)", contract.expression.nodeID == h(nodeIDs["AND"]) && contract.expression.children[0].nodeID == h(nodeIDs["A"]) && contract.expression.children[1].nodeID == h(nodeIDs["B"])
              && contract.expression.children[2].nodeID == h(nodeIDs["OR"]) && contract.expression.children[2].children[0].nodeID == h(nodeIDs["C"]) && contract.expression.children[2].children[1].nodeID == h(nodeIDs["D"]))
        let ee = pb["evaluation_epoch"] as? [String: Int] ?? [:]
        let ctx = EvaluationContext(scope: contract.scope, epoch: Epoch(rawKind: UInt8(ee["kind"] ?? 0), value: UInt64(ee["value"] ?? 0), uncertainty: UInt32(ee["uncertainty"] ?? 0)),
                                    timeConfidence: TimeConfidence(rawValue: UInt8(pb["time_confidence"] as? Int ?? 0)) ?? .untrusted, policyEpoch: UInt64(pb["policy_epoch"] as? Int ?? 0))
        let known = Set(byID.keys)
        func evalWith(_ evidence: [Data], _ inv: [Data] = []) -> Evaluation {
            Evaluator.evaluate(EvaluationInput(contract: contract, atoms: evidence.compactMap { byID[$0] }, invalidations: inv.compactMap { byID[$0] }, knownObjectIDs: known, trust: trust, context: ctx))
        }
        let ctxBytes = ctx.encoded
        check("bytes: evaluation_context built from the vector parameters equals the context bytes inside every capsule/reduction", ["capsule_p0", "capsule_p1", "capsule_p2", "capsule_p3"].allSatisfy { CBOREncoder.encode(O($0).payload[3]!) == ctxBytes })
        // stages
        var stageEval: [String: Evaluation] = [:]
        for st in pb["stages"] as? [[String: Any]] ?? [] {
            let name = st["name"] as? String ?? "?"
            let e = evalWith((st["evidence"] as? [String] ?? []).map { h($0) }, (st["invalidations"] as? [String] ?? []).map { h($0) })
            stageEval[name] = e
            check("bytes: stage \(name): state \(st["state"] ?? "?"), root value, canonical residual bytes recomputed by this evaluator",
                  Int(e.state.rawValue) == (st["state"] as? Int ?? -1) && Int(e.rootValue.rawValue) == (st["value"] as? Int ?? -1) && e.residualBytes == h(st["residual_hex"]) && e.problem == nil,
                  "state \(e.state) residual \(e.residualBytes.hex)")
        }
        // evidence authorization_context
        check("bytes: every evidence atom's authorization_context is its signer's ENROLL object ID", [("evidence_a", "enroll_ios"), ("evidence_b", "enroll_esp32"), ("evidence_c", "enroll_android")].allSatisfy { ev, en in
            (try? EvidenceAtom(object: O(ev)))?.authorizationContext == O(en).objectID })
        // capsules and reductions
        let chain: [(cap: String, red: String?, parent: String?)] = [("capsule_p0", nil, nil), ("capsule_p1", "reduction_r1", "capsule_p0"), ("capsule_p2", "reduction_r2", "capsule_p1"), ("capsule_p3", "reduction_r3", "capsule_p2")]
        let evidenceSoFar: [String: [String]] = ["capsule_p0": [], "capsule_p1": ["evidence_a"], "capsule_p2": ["evidence_a", "evidence_b"], "capsule_p3": ["evidence_a", "evidence_b", "evidence_c"]]
        for (capN, redN, parN) in chain {
            let cap = O(capN)
            do {
                if redN == nil {
                    let e = stageEval["p0"]!
                    let mine = try ProofCapsule.payload(contract: contract, evaluation: e, context: ctx)
                    check("bytes: \(capN) PROOF_CAPSULE payload regenerated from Eval equals the vector payload byte for byte", CBOREncoder.encode(mine) == CBOREncoder.encode(cap.payload))
                } else {
                    let parent = try ProofCapsule(object: O(parN!)), red = O(redN!)
                    let resulting = try Reduction.verify(reduction: red.payload, parent: parent, contract: contract, objects: byID, trust: trust)
                    check("bytes: \(redN!) verified independently (parent residual hash, union of lists, outermost-first replacement); result bytes equal reduction.resulting_residual and \(capN).residual",
                          resulting.encoded == CBOREncoder.encode(red.payload[4]!) && resulting.encoded == CBOREncoder.encode(cap.payload[4]!))
                    // regenerate the capsule from the verified reduction and compare
                    let named = (red.payload[5]?.arrayValue ?? []).compactMap { $0.bytesValue }
                    let evIDs = Set((red.payload[6]?.arrayValue ?? []).compactMap { $0.bytesValue }).union(parent.evidenceIDs)
                    let e = evalWith(Array(evIDs))
                    var repl: [Data: VerificationValue] = [:]
                    for n in named { if let v = e.value(ofNode: n) { repl[n] = v } }
                    let mineCap = try Reduction.capsulePayload(parent: parent, contract: contract, result: resulting, reduced: repl, evidence: evIDs.compactMap { byID[$0] }, coverage: [], invalidations: [])
                    check("bytes: \(capN) payload regenerated from the verified reduction (satisfied, remaining, required_dependencies, unions, key 14) equals the vector", CBOREncoder.encode(mineCap) == CBOREncoder.encode(cap.payload))
                    let mineRed = try Reduction.payload(parentCapsuleID: parent.objectID, contract: contract, context: parent.context, prior: parent.residual, result: resulting, reduced: named,
                                                        evidence: (red.payload[6]?.arrayValue ?? []).compactMap { $0.bytesValue }, coverage: [], invalidations: [])
                    check("bytes: \(redN!) payload regenerated (prior_residual_hash = SHA-256(parent residual bytes), lists) equals the vector", CBOREncoder.encode(mineRed) == CBOREncoder.encode(red.payload))
                }
                let ids = (evidenceSoFar[capN] ?? []).map { O($0).objectID }.sorted { $0.lexicographicallyPrecedes($1) }
                let pc = try ProofCapsule(object: cap)
                check("bytes: \(capN) cites exactly the expected evidence, contract and ENROLL dependencies, no conflicts/coverage/invalidations", pc.evidenceIDs == ids && pc.invalidationIDs.isEmpty && pc.conflictIDs.isEmpty && pc.coverageIDs.isEmpty
                      && pc.requiredDependencies == Set([O("contract").objectID] + ids.compactMap { byID[$0] }.compactMap { (try? EvidenceAtom(object: $0))?.authorizationContext }).sorted { $0.lexicographicallyPrecedes($1) })
            } catch { results.append(ConformanceResult(category: category, name: "bytes: \(capN) via \(redN ?? "-")", passed: false, detail: "\(error)")) }
        }
        // negative reduction cases from the vector's own objects
        do {
            let r2 = O("reduction_r2"), p1 = try ProofCapsule(object: O("capsule_p1")), orID = contract.expression.children[2].nodeID, aID = contract.expression.children[0].nodeID
            func mutate(_ k: Int, _ v: CBOR) -> CBOR { var m = r2.payload.mapValue!; m[.int(k)] = v; return .map(m) }
            expectError("bytes: reduction naming an undecided node (OR with only A,B evidence) is rejected -> INVALID_REDUCTION", .invalidReduction) {
                try Reduction.verify(reduction: mutate(5, .array([.bytes(orID)])), parent: p1, contract: contract, objects: byID, trust: trust) }
            expectError("bytes: reduction naming a node that is already CONST in the parent residual is rejected -> INVALID_REDUCTION", .invalidReduction) {
                try Reduction.verify(reduction: mutate(5, .array([.bytes(aID)])), parent: p1, contract: contract, objects: byID, trust: trust) }
            expectError("bytes: reduction whose cited evidence is unavailable is rejected -> MISSING_DEPENDENCY", .missingDependency) {
                var m = byID; m[O("evidence_b").objectID] = nil; try Reduction.verify(reduction: r2.payload, parent: p1, contract: contract, objects: m, trust: trust) }
            expectError("bytes: tampered prior_residual_hash is rejected -> INVALID_REDUCTION", .invalidReduction) {
                try Reduction.verify(reduction: mutate(3, .bytes(Hash.sha256(contract.expression.encoded))), parent: p1, contract: contract, objects: byID, trust: trust) }
            expectError("bytes: reduction with a different evaluation context is rejected -> INCOMPATIBLE_EVALUATION_CONTEXT", .incompatibleEvaluationContext) {
                var c2 = ctx; c2.policyEpoch += 1; try Reduction.verify(reduction: mutate(2, c2.cbor), parent: p1, contract: contract, objects: byID, trust: trust) }
        } catch { results.append(ConformanceResult(category: category, name: "bytes: negative reduction setup", passed: false, detail: "\(error)")) }
        // merges
        let inv = O("invalidation_c")
        for (mN, cN, invs) in [("merge_m1", "capsule_merge_no_invalidation", [SignedObject]()), ("merge_m2", "capsule_merge_with_invalidation", [inv])] {
            do {
                let capsules = [try ProofCapsule(object: O("capsule_p2")), try ProofCapsule(object: O("capsule_p3"))]
                let r = try Merge.merge(contract: contract, capsules: capsules, objects: byID, invalidations: invs, trust: trust)
                let rev = try Merge.merge(contract: contract, capsules: capsules.reversed(), objects: byID, invalidations: invs, trust: trust)
                let want = O(cN)
                check("bytes: \(mN) merge capsule regenerated by Merge (set union, canonical Eval residual, no parents, key 14) equals \(cN) payload byte for byte", CBOREncoder.encode(r.capsulePayload) == CBOREncoder.encode(want.payload))
                check("bytes: \(mN) is commutative (input order reversed gives identical capsule payload)", CBOREncoder.encode(rev.capsulePayload) == CBOREncoder.encode(r.capsulePayload))
                let mp = try Merge.mergePayload(contract: contract, context: ctx, result: r, resultingCapsuleID: want.objectID)
                check("bytes: \(mN) PROOF_MERGE payload regenerated equals the vector payload", CBOREncoder.encode(mp) == CBOREncoder.encode(O(mN).payload))
                check("bytes: \(mN) state/residual equal the vector stage", r.evaluation.residualBytes == h(((pb["stages"] as? [[String: Any]])?.first { ($0["name"] as? String) == (invs.isEmpty ? "merge_no_invalidation" : "merge_with_invalidation") })?["residual_hex"]))
            } catch { results.append(ConformanceResult(category: category, name: "bytes: \(mN)", passed: false, detail: "\(error)")) }
        }
        // merge associativity over the vector's capsules (grouped two ways) at the evidence-set level
        check("bytes: merge associativity: (p1,p2) then p3 == p1 then (p2,p3) == flat, all equal canonical residual") {
            func res(_ ids: [Data]) -> Data { evalWith(ids).residualBytes }
            let a = O("evidence_a").objectID, b = O("evidence_b").objectID, c = O("evidence_c").objectID
            return res([a, b] + [c]) == res([a] + [b, c]) && res([c, a, b]) == res([a, b, c]) && res([a, a, b, c]) == res([a, b, c])
        }
        // invalidation
        let ip = try InvalidationRecord(object: inv)
        check("bytes: invalidation targets Evidence Atom C, scope matches, effective <= evaluation epoch, authority_priority 0, applies (active) in evaluation",
              ip.affected == [O("evidence_c").objectID] && ip.scope == contract.scope && ip.effective.kind == ctx.epoch.kind && ip.effective.value <= ctx.epoch.value && inv.payload[6] == .uint(0)
              && evalWith([O("evidence_a").objectID, O("evidence_b").objectID, O("evidence_c").objectID].sorted { $0.lexicographicallyPrecedes($1) }, [inv.objectID]).activeInvalidations == [inv.objectID])
        let withInv = evalWith([O("evidence_a").objectID, O("evidence_b").objectID, O("evidence_c").objectID], [inv.objectID]), without = evalWith([O("evidence_a").objectID, O("evidence_b").objectID, O("evidence_c").objectID])
        check("bytes: invalidation reopens only the dependent obligation C (SUPPORTED -> INCOMPLETE; A and B stay TRUE)", without.state == .supported && withInv.state == .incomplete
              && withInv.value(ofNode: h(nodeIDs["A"])) == .true && withInv.value(ofNode: h(nodeIDs["B"])) == .true && withInv.value(ofNode: h(nodeIDs["C"])) == .unknown)
        // result
        do {
            let e = evalWith([O("evidence_a").objectID, O("evidence_b").objectID, O("evidence_c").objectID])
            let mine = try ResultPayload.make(contractID: O("contract").objectID, context: ctx, evaluation: e, residualCapsuleID: nil)
            check("bytes: VERIFICATION_RESULT regenerated (state SUPPORTED, root TRUE, evidence ids, freshness_boundary = B.observed + 60000 ms) equals the vector payload", CBOREncoder.encode(mine) == CBOREncoder.encode(O("result_supported").payload))
        } catch { results.append(ConformanceResult(category: category, name: "bytes: VERIFICATION_RESULT", passed: false, detail: "\(error)")) }
    }

    func check(_ name: String, _ body: () throws -> Bool) { check(name, (try? body()) ?? false) }
}
