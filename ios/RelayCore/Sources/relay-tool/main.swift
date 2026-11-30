import Foundation
import CryptoKit
import RelayProtocol
import RelayKit
import RelayStore
import RelayConformance

// relay-tool: host-side helper for provisioning and conformance (macOS). Not part of the protocol.
func die(_ s: String) -> Never { FileHandle.standardError.write(Data((s + "\n").utf8)); exit(2) }
let args = Array(CommandLine.arguments.dropFirst())
let usage = """
relay-tool commands
  authority-new <dir>                  create <dir>/authority.key + workspace.hex (workspace authority for a test workspace)
  authority-show <dir>                 print workspace ID and authority COSE_Key (hex) to pin on every device
  enroll <dir> <device-cose-key-hex> [roles-int]   print the ENROLL credential (outer transfer record, hex) for a device
                                       roles default 0x1B = TRANSPORT|VERIFY|CONTRACT_APPROVER|EVIDENCE_AUTHORITY
  provision-blob <dir> <device-cose-key-hex> [roles-int]   print a provisioning blob hex (workspace, authority key, credential, epochs)
                                       accepted by the iOS app 'Import trust' and shaped like the ESP32 `relay-provision` line
  inspect <record-hex>                 parse and verify a transfer record using its embedded/ENROLL keys (HELLO only)
  conformance <vectors-dir>            run the golden vectors and print real pass/fail counts
"""
guard let cmd = args.first else { print(usage); exit(1) }

func loadAuthority(_ dir: String) -> (DeviceIdentity, Data) {
    guard let k = try? Data(contentsOf: URL(fileURLWithPath: dir + "/authority.key")), let pk = try? P256.Signing.PrivateKey(rawRepresentation: k),
          let ws = (try? String(contentsOfFile: dir + "/workspace.hex", encoding: .utf8)).flatMap({ Data(hex: $0.trimmingCharacters(in: .whitespacesAndNewlines)) }) else { die("cannot read authority in \(dir)") }
    return (DeviceIdentity(privateKey: pk), ws)
}

switch cmd {
case "authority-new":
    guard args.count == 2 else { die(usage) }
    try FileManager.default.createDirectory(atPath: args[1], withIntermediateDirectories: true)
    let a = DeviceIdentity.generate(); let ws = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    try a.privateKey.rawRepresentation.write(to: URL(fileURLWithPath: args[1] + "/authority.key"))
    try ws.hex.write(toFile: args[1] + "/workspace.hex", atomically: true, encoding: .utf8)
    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: args[1] + "/authority.key")
    print("workspace_id   \(ws.hex)\nauthority_key  \(a.coseKey.encoded.hex)\nauthority_id   \(a.deviceID.hex)")
case "authority-show":
    guard args.count == 2 else { die(usage) }
    let (a, ws) = loadAuthority(args[1])
    print("workspace_id   \(ws.hex)\nauthority_key  \(a.coseKey.encoded.hex)\nauthority_id   \(a.deviceID.hex)")
case "enroll":
    guard args.count >= 3 else { die(usage) }
    let (a, ws) = loadAuthority(args[1])
    guard let kd = Data(hex: args[2]), let key = try? COSEKey(encoded: kd) else { die("device key is not a valid canonical COSE_Key hex") }
    let roles = args.count > 3 ? UInt32(args[3].hasPrefix("0x") ? String(args[3].dropFirst(2)) : args[3], radix: args[3].hasPrefix("0x") ? 16 : 10) ?? RelayNode.allRoles : RelayNode.allRoles
    let seqFile = args[1] + "/sequence.txt"
    let seq = ((try? String(contentsOfFile: seqFile, encoding: .utf8)).flatMap { UInt64($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0) + 1
    try String(seq).write(toFile: seqFile, atomically: true, encoding: .utf8)
    let o = try RelayNode.issueEnrollment(authority: a, workspaceID: ws, subject: key, roles: roles, sequence: seq)
    print("device_id      \(key.deviceID.hex)\nobject_id      \(o.objectID.hex)\nroles          0x\(String(roles, radix: 16))\ncredential_record_hex \(o.transferRecord.hex)")
case "provision-blob":
    guard args.count >= 3 else { die(usage) }
    let (a, ws) = loadAuthority(args[1])
    guard let kd = Data(hex: args[2]), let key = try? COSEKey(encoded: kd) else { die("device key is not a valid canonical COSE_Key hex") }
    let roles = args.count > 3 ? UInt32(args[3].hasPrefix("0x") ? String(args[3].dropFirst(2)) : args[3], radix: args[3].hasPrefix("0x") ? 16 : 10) ?? RelayNode.allRoles : RelayNode.allRoles
    let seqFile = args[1] + "/sequence.txt"
    let seq = ((try? String(contentsOfFile: seqFile, encoding: .utf8)).flatMap { UInt64($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0) + 1
    try String(seq).write(toFile: seqFile, atomically: true, encoding: .utf8)
    let o = try RelayNode.issueEnrollment(authority: a, workspaceID: ws, subject: key, roles: roles, sequence: seq)
    print(try ProvisioningBlob.make(workspaceID: ws, authority: a.coseKey, credential: o).encoded.hex)
case "inspect":
    guard args.count == 2, let d = Data(hex: args[1]) else { die(usage) }
    let o = try SignedObject.parse(transferRecord: d) { _ in nil }
    print("type \(o.messageType) id \(o.objectID.hex) origin \(o.origin.hex) seq \(o.envelope.sequence)")
case "conformance":
    guard args.count == 2 else { die(usage) }
    let r = GoldenVectorRunner(vectorsDirectory: URL(fileURLWithPath: args[1])).runAll()
    for x in r where !x.passed { print("FAIL [\(x.category)] \(x.name): \(x.detail)") }
    print("golden-vector: \(r.filter { $0.passed }.count)/\(r.count) passed")
    exit(r.allSatisfy { $0.passed } ? 0 : 1)
default: print(usage); exit(1)
}
