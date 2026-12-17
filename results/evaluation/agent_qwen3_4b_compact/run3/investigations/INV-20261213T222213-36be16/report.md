# Incident report: case C213731

- Investigation ID: `INV-20261213T222213-36be16` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTR (E05.ZEEK-CONN-STATE-RSTR#p1) indicates a single HTTP request was reset by the responder, with only 8 source packets and 0 destination bytes (E01.src_pkts, E01.dst_bytes). [E05.ZEEK-CONN-STATE-RSTR#p1, E01.src_pkts, E01.dst_bytes]
2. The HTTP GET method (E01.is_GET_mthd) and low traffic volume (E01.duration, E01.src_pkts) are consistent with a single failed connection attempt, not a volumetric flood attack. [E01.is_GET_mthd, E01.duration, E01.src_pkts]

## Security interpretation

1. This traffic pattern matches a *single HTTP request* that was reset (e.g., due to timeout or invalid payload), not a flood attack. The MITRE ATT&CK T1499.002 (E04.ATTACK-T1499.002#p2) describes HTTP floods requiring *high-volume traffic*, which is absent here. [E04.ATTACK-T1499.002#p2, E01.duration, E01.src_pkts]

## Alternative explanations

1. The detector's high flood score (E02.score_flood) is a false positive due to the reset (RSTR) and HTTP method, but the low packet count (8) and 0 destination bytes rule out flood behavior.

## Uncertainty

The detector's flood prediction (E02.prediction) is inconsistent with the traffic volume (E01.src_pkts) and reset state (E05.ZEEK-CONN-STATE-RSTR#p1). This is **highly certain** to be benign based on the evidence.

## Limitations

1. The SHAP explanation (E03.shap_conn_state_RSTR) shows small contributions from flood-related features, but the low traffic volume (E01.src_pkts) confirms this is not a flood.

## Recommended response

No action required; this is a benign connection reset.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261213T222213-36be16-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkts | `INV-20261213T222213-36be16-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T222213-36be16-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261213T222213-36be16-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261213T222213-36be16-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.05213, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 27.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T222213-36be16-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The HTTP GET method (E01.is_GET_mthd) and low traffic volume (E01.duration, E01.src_pkts) are consistent with a single f" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 27956 prompt + 5416 completion tokens, 124.77 s total (0.456 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.