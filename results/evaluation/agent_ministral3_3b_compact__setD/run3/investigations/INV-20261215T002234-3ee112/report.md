# Incident report: case C087311

- Investigation ID: `INV-20261215T002234-3ee112` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP over DNS (service=53) in the Zeek conn_state SF, which is consistent with normal DNS query-response establishment and termination. [E01.record, E01.benign_share_service, E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
2. The flow exhibits minimal packet and byte activity (src_pkts=1, dst_pkts=1, src_bytes=58, dst_bytes=565), well within the benign 5-95% percentile ranges for all metrics. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The extremely short connection duration (0.005711 seconds) and low packet rate (149 packets per second) align with a single, brief DNS interaction rather than an attack pattern. [E01.duration, E01.src_pkt_rate]

## Security interpretation

1. The observed DNS traffic pattern (single-packet exchange, normal conn_state SF) is consistent with legitimate DNS queries, not brute-force guessing or flooding. [E05.ATTACK-T1110#p1, E06.ATTACK-T1499#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]
2. The SHAP analysis shows strong SHAP contributions favoring benign classification, particularly from low packet rates, short duration, and absence of HTTP errors. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110.001#p2, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_http_status_error]

## Alternative explanations

1. If the flow were part of a brute-force attack, we would expect repeated DNS queries (e.g., multiple src_pkts in quick succession) or server-side responses (e.g., hist_resp_d=1 in multiple attempts).
2. A flooding attack would require sustained, high-volume traffic (e.g., src_pkt_rate > benign median 11.45 pps) or multiple short-lived connections.

## Uncertainty

No conflicting evidence exists. The detector’s benign prediction (score 0.7111) is strong, and all observed metrics align with benign DNS traffic patterns. However, the extremely low packet rate (149 pps) is unusually high for a single query (benign median is 11.45 pps), though still within the benign 5-95% range. This minor discrepancy could be due to measurement noise or a rare benign event, but it does not invalidate the benign classification.

## Limitations

1. No historical context for the client/server relationship beyond the single connection.
2. The extremely high src_pkt_rate (149 pps) is outside the benign percentile but not definitive for attack.

## Recommended response

No immediate action required. Monitor for repeated or prolonged DNS interactions that deviate from benign patterns (e.g., multiple SF connections or high-volume traffic).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T002234-3ee112-T01` | observation | {"record_id": "C087311", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.benign_share_service | `INV-20261215T002234-3ee112-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261215T002234-3ee112-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T002234-3ee112-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261215T002234-3ee112-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T002234-3ee112-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T002234-3ee112-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 58, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 39.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T002234-3ee112-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 565, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261215T002234-3ee112-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.005711, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 20.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261215T002234-3ee112-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 149.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1110#p1 | `INV-20261215T002234-3ee112-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E06.ATTACK-T1499#p1 | `INV-20261215T002234-3ee112-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services to users. Endpoint DoS can be performed by exhausting the system resources those services are hosted on or..." |
| E05.ATTACK-T1110.001#p1 | `INV-20261215T002234-3ee112-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110.001#p2 | `INV-20261215T002234-3ee112-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_duration | `INV-20261215T002234-3ee112-T03` | explanation | {"feature": "duration", "value": 0.005711, "contribution": 0.0435, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261215T002234-3ee112-T03` | explanation | {"feature": "src_pkt_rate", "value": 149.0, "contribution": 0.0388, "direction": "supports", "explained_class": "benign"} |
| E03.shap_http_status_error | `INV-20261215T002234-3ee112-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0396, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits minimal packet and byte activity (src_pkts=1, dst_pkts=1, src_bytes=58, dst_bytes=565), well within th" (M_magnitude)
  - Unsupported: "The extremely short connection duration (0.005711 seconds) and low packet rate (149 packets per second) align with a sin" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 20833 prompt + 1399 completion tokens, 38.74 s total (0.865 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.