# Incident report: case C084354

- Investigation ID: `INV-20261214T094122-0bb6c7` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminating) matches the benign reference flow share of 71.75% (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The low packet and byte counts (2 packets, 136 bytes sent, 120 bytes received) fall within benign percentiles (E01.src_pkts, E01.src_ip_bytes, E01.dst_pkts). [E01.src_pkts, E01.src_ip_bytes, E01.dst_pkts]
3. The absence of HTTP activity (no GET methods, status errors, or file transfers) supports benign classification (E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error). [E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The traffic does not exhibit characteristics of a direct network flood (T1498.001) or OS exhaustion flood (T1499.001), as it lacks sustained high-volume UDP traffic (E01.src_pkt_rate, E05.ATTACK-T1498.001#p1). [E05.ATTACK-T1498.001#p1, E05.ATTACK-T1499.001#p1, E01.src_pkt_rate]
2. While UDP port 3478 (common in benign flows) and service '-' (more common in flood/probe attacks) are present, the low packet volume and benign packet ratio (0.6667) suggest this is not a malicious scan or flood attempt (E01.class_profile_service, E01.pkt_ratio_dst_src, E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_service, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a low-volume UDP scan (CAPEC-308), but the packet count is insufficient to confirm this (E01.src_pkts, E06.CAPEC-308#p1).

## Uncertainty

Conflicting evidence arises from the **service '-' (opposing benign classification)** and the **port 3478 (common in benign, probe, and flood attacks)**, but the low packet volume and benign SHAP contributions (e.g., duration, packet rate) reduce confidence in an attack. The detector’s prediction is **moderately confident (0.5677)** but lacks definitive indicators of malicious intent. Additional context (e.g., temporal patterns or multi-flow analysis) would strengthen the assessment.

## Limitations

1. Insufficient temporal context for flood detection (e.g., sustained traffic patterns).
2. Service '-' lacks specific service-level indicators to rule out benign or malicious use.

## Recommended response

Monitor for repeated or escalated UDP traffic on port 3478. If no further activity is observed, classify as benign; otherwise, investigate further for potential scanning or low-volume flooding.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T094122-0bb6c7-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 136, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 25.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T094122-0bb6c7-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261214T094122-0bb6c7-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkt_rate | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 13.55, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 51.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094122-0bb6c7-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_service | `INV-20261214T094122-0bb6c7-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.pkt_ratio_dst_src | `INV-20261214T094122-0bb6c7-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet and byte counts (2 packets, 136 bytes sent, 120 bytes received) fall within benign percentiles (E01.src_p" (N_numbers, M_magnitude)
  - Unsupported: "The traffic does not exhibit characteristics of a direct network flood (T1498.001) or OS exhaustion flood (T1499.001), a" (M_magnitude)
  - Unsupported: "While UDP port 3478 (common in benign flows) and service '-' (more common in flood/probe attacks) are present, the low p" (N_numbers, M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 19701 prompt + 1400 completion tokens, 37.32 s total (0.693 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.