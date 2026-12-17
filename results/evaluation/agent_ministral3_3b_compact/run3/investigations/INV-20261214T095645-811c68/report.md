# Incident report: case C027204

- Investigation ID: `INV-20261214T095645-811c68` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection state is 'SF' (established and terminated), occurring in 0.7175 of benign flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. The traffic consists of a single packet exchange (src_pkts=1, dst_pkts=1), within benign percentile ranges (E01.src_pkts, E01.dst_pkts). [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The low packet rate (8.537 packets per second) and short duration (0.1161 seconds) align with benign, sporadic UDP communication rather than a flooding attack (E01.src_pkt_rate, E01.duration). [E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. The connection port (3478) is commonly used for VoIP (e.g., Session Initiation Protocol), but this is not definitive evidence of benign intent (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the UDP protocol alone is rare in benign web traffic (E01.benign_share_proto). The detector’s confidence (0.8677) is high, but the model’s attribution (e.g., SHAP values) does not explain the UDP protocol’s role in benign vs. attack classification. The absence of additional context (e.g., application-layer details) limits certainty.

## Limitations

1. No HTTP/TCP traffic observed (E01.http_trans_depth, E01.is_GET_mthd).

## Recommended response

Monitor for repeated or escalated UDP traffic on port 3478, but no immediate action is required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T095645-811c68-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_conn_state | `INV-20261214T095645-811c68-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261214T095645-811c68-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T095645-811c68-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T095645-811c68-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.CAPEC-486#p1 | `INV-20261214T095645-811c68-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkt_rate | `INV-20261214T095645-811c68-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 8.537, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 46.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T095645-811c68-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet rate (8.537 packets per second) and short duration (0.1161 seconds) align with benign, sporadic UDP commu" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14904 prompt + 902 completion tokens, 29.52 s total (0.652 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.