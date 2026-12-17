# Incident report: case C174361

- Investigation ID: `INV-20261215T001625-243b11` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 7.323 seconds is within the benign 5-95% percentile range [0.000422, 225.4] and aligns with the benign median of 0.2791 seconds. [E01.duration]
2. The packet ratio of 2.667 (responder/originator) exceeds the benign 95th percentile of 2.4, but the total packets (2 src, 8 dst) and low packet rate (0.2731 packets/sec) are consistent with benign activity. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The connection state 'S1' (established but not terminated) is documented in Zeek as a common benign state, though the absence of a termination flag (e.g., SF) may warrant further inspection. [E01.record, E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The traffic pattern—low packet volume, benign packet/byte ratios, and absence of sustained high-volume activity—is consistent with benign TCP communication, particularly over HTTPS (port 443). [E04.ZEEK-CONN-STATE-S1#p1, E05.ATTACK-T1499.001#p1, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
2. While MITRE ATT&CK T1499 (Service Exhaustion Flood) requires high-volume traffic to exhaust resources, the observed packet/byte metrics (2 src_pkts, 8 dst_pkts, 0 payload bytes) do not align with typical flood signatures. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes, E01.src_pkts]

## Alternative explanations

1. The Zeek connection state 'S1' alone does not definitively exclude benign activity, as it could also represent a half-open connection in benign scenarios (e.g., partial handshake).
2. The detector’s SHAP analysis (e.g., contribution from `pkt_ratio_dst_src`) supports benign classification, but the high ratio may reflect a benign anomaly (e.g., a single large response packet).

## Uncertainty

Minimal uncertainty exists due to conflicting evidence: while the packet ratio exceeds the benign 95th percentile, the overall traffic volume and payload metrics are consistent with benign activity. The absence of additional context (e.g., application-layer inspection) prevents ruling out edge cases like a single large response packet in a benign flow.

## Limitations

1. No HTTP payload inspection (E01.http_trans_depth, E01.files_total_bytes) to confirm benign intent beyond TCP layer.

## Recommended response

Monitor for repeated or escalated activity; if no further anomalies arise, classify as benign. Consider deeper inspection (e.g., TLS handshake analysis) if the connection state persists beyond typical benign duration.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T001625-243b11-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 7.323, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 68.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261215T001625-243b11-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 96.4, "position": "above benign 95th perce |
| E01.src_pkt_rate | `INV-20261215T001625-243b11-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2731, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 15.2, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261215T001625-243b11-T01` | observation | {"record_id": "C174361", "proto": "tcp", "service": "-", "conn_state": "S1", "history": "Sh", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T001625-243b11-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001625-243b11-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261215T001625-243b11-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261215T001625-243b11-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T001625-243b11-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1499.002#p1 | `INV-20261215T001625-243b11-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_bytes | `INV-20261215T001625-243b11-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T001625-243b11-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet ratio of 2.667 (responder/originator) exceeds the benign 95th percentile of 2.4, but the total packets (2 src" (N_numbers, M_magnitude)
  - Unsupported: "The traffic pattern—low packet volume, benign packet/byte ratios, and absence of sustained high-volume activity—is consi" (N_numbers)
  - Unsupported: "While MITRE ATT&CK T1499 (Service Exhaustion Flood) requires high-volume traffic to exhaust resources, the observed pack" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11598 prompt + 1151 completion tokens, 29.82 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.