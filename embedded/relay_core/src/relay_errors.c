#include "relay/relay_types.h"
const char *relay_err_name(int c) {
  switch (c) {
    case 0: return "OK"; case 1001: return "UNSUPPORTED_PROTOCOL"; case 1002: return "UNSUPPORTED_SCHEMA"; case 1003: return "UNSUPPORTED_OPERATOR";
    case 1101: return "INVALID_SIGNATURE"; case 1102: return "UNAUTHORIZED_SOURCE"; case 1103: return "UNTRUSTED_WORKSPACE";
    case 1104: return "AUTHENTICATION_FAILED"; case 1105: return "REPLAY_OR_SEQUENCE_ROLLBACK"; case 1201: return "INVALID_OBJECT";
    case 1202: return "MISSING_DEPENDENCY"; case 1203: return "EXPIRED_OBJECT"; case 1204: return "INSUFFICIENT_STORAGE";
    case 1205: return "OBJECT_TOO_LARGE"; case 1206: return "LIMIT_EXCEEDED"; case 1207: return "INVALID_CANONICAL_ENCODING";
    case 1301: return "COMMUNICATION_INTERRUPTED"; case 1302: return "TRANSFER_TIMEOUT"; case 1303: return "FRAGMENT_INTEGRITY_FAILED";
    case 1304: return "FLOW_CONTROL_VIOLATION"; case 1401: return "INFERENCE_UNAVAILABLE"; case 1402: return "INFERENCE_PROHIBITED";
    case 1501: return "INVALID_REDUCTION"; case 1502: return "INCOMPATIBLE_CONTRACT"; case 1503: return "UNRESOLVED_CONTRADICTION";
    case 1504: return "INCOMPATIBLE_EVALUATION_CONTEXT"; case -1: return "L_FAULT"; case -2: return "L_NOTFOUND"; case -3: return "L_STATE";
    case -4: return "L_BUFFER"; case -5: return "L_CRYPTO"; case -6: return "L_DUPLICATE"; default: return "?";
  }
}
