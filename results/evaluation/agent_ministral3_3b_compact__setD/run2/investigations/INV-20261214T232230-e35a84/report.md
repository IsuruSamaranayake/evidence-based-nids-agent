# Incident report: case C087311

- Investigation ID: `INV-20261214T232230-e35a84` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection is a DNS query (service= [E01.benign_share_service]
3. The connection state 'SF' is consistent with normal DNS query behavior, occurring in 0.7175 of benign flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
4. The duration (0.005711 seconds) and packet counts (1 src pkt, 1 dst pkt) are within benign percentiles (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The traffic does not exhibit characteristics of a UDP flood attack (CAPEC-486), as it lacks excessive packet volume (E01.src_pkt_rate, E01.pkt_ratio_dst_src). [E05.CAPEC-486#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]
2. The single-packet exchange aligns with benign DNS activity rather than a UDP scan (CAPEC-308), which typically involves probing closed ports (E01.src_pkts, E01.dst_pkts, E01.history_flags). [E05.CAPEC-308#p1, E01.src_pkts, E01.dst_pkts, E01.history_flags]

## Alternative explanations

1. The high packet rate (149 pps) is unusual but still within benign bounds for UDP/DNS traffic (E01.src_pkt_rate, E01.benign_share_proto).
2. The detector’s SHAP analysis supports benign classification primarily through low-contribution features like short duration and absence of HTTP errors (E03.shap_duration, E03.shap_http_status_error).

## Uncertainty

Minimal uncertainty due to conflicting evidence for attack mechanisms. The detector’s prediction (0.7111 benign score) is strong, but the high packet rate (149 pps) could theoretically be misclassified as a benign anomaly if the training data did not include high-rate DNS queries. No conflicting attack signatures (e.g., CAPEC-300, CAPEC-308) align with the observed traffic.

## Limitations

1. No additional historical context or multi-packet sequence analysis was available beyond the single connection (E01.hist_len).

## Recommended response

Monitor for repeated or escalated DNS queries; no immediate action required for this single benign interaction.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T232230-e35a84-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T232230-e35a84-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261214T232230-e35a84-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T232230-e35a84-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.005711, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 20.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T232230-e35a84-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T232230-e35a84-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T232230-e35a84-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkt_rate | `INV-20261214T232230-e35a84-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 149.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T232230-e35a84-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E05.CAPEC-308#p1 | `INV-20261214T232230-e35a84-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.history_flags | `INV-20261214T232230-e35a84-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic does not exhibit characteristics of a UDP flood attack (CAPEC-486), as it lacks excessive packet volume (E01" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 23056 prompt + 1406 completion tokens, 39.33 s total (0.462 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.