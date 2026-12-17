# Incident report: case C213396

- Investigation ID: `INV-20261214T123410-e8a354` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign flows, occurring in 71.75% of benign reference connections (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The UDP protocol usage (43.69% share in benign flows) and absence of HTTP activity (E01.http_trans_depth = 0) are consistent with benign network traffic patterns (E01.benign_share_proto, E01.http_trans_depth). [E01.benign_share_proto, E01.http_trans_depth]

## Security interpretation

1. The low packet rate (3.478 packets/sec) and benign percentile placement (39.5%) suggest normal, non-attacking traffic behavior, though single-packet exchanges (1 src pkt, 1 dst pkt) are rare in benign flows (8.8% percentile). [E04.ZEEK-CONN-STATE-SF#p1, E05.CAPEC-486#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]

## Alternative explanations

1. The port 3478 (common in benign, flood, and probe attacks) and service '-' (opposing benign SHAP contribution) could theoretically indicate a flood or probe attempt, but the detector’s weak benign prediction (0.6006) and conflicting SHAP contributions (E03.shap_service_-) suggest ambiguity.
2. UDP floods (CAPEC-486) can use SF state and single-packet exchanges, but the detector’s primary explanation (benign) is supported by the connection state and protocol alignment (E01.benign_share_proto, E01.benign_share_conn_state).

## Uncertainty

Conflicting evidence exists: while benign features dominate (E01.benign_share_proto, E01.benign_share_conn_state), the single-packet exchange and port 3478 align with flood/probe attacks (E01.class_profile_dst_port, E05.CAPEC-486#p1). The detector’s weak benign prediction (0.6006) and SHAP contributions opposing benign service (-) introduce uncertainty. **No definitive evidence excludes flood/probe risks.**

## Limitations

1. Lack of HTTP activity (E01.http_trans_depth) and benign SHAP contributions for service '-' (E03.shap_service_-) reduce confidence in benign classification.
2. Insufficient evidence for flood/probe attribution due to benign class overlap in port 3478 and UDP usage (E01.class_profile_dst_port, E01.class_profile_proto).

## Recommended response

Monitor for repeated or escalated UDP traffic on port 3478. If no further activity is observed, classify as benign; otherwise, investigate potential flood/probe behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T123410-e8a354-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.benign_share_proto | `INV-20261214T123410-e8a354-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.http_trans_depth | `INV-20261214T123410-e8a354-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T123410-e8a354-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.CAPEC-486#p1 | `INV-20261214T123410-e8a354-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkts | `INV-20261214T123410-e8a354-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T123410-e8a354-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T123410-e8a354-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.478, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet rate (3.478 packets/sec) and benign percentile placement (39.5%) suggest normal, non-attacking traffic be" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14998 prompt + 1177 completion tokens, 31.97 s total (0.655 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.