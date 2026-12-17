# Incident report: case C093900

- Investigation ID: `INV-20261215T001414-cf8dd4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which occurs in 43.69% of benign reference flows (E01.benign_share_proto) but also aligns with flood mechanisms (E01.class_profile_proto). [E01.benign_share_proto, E01.class_profile_proto]
2. The packet rate of 4.795 packets per second exceeds the benign median of 11.45 packets/sec (E01.src_pkt_rate) but falls within the benign 5-95% range [0.1212, 1182.0], supporting potential flood activity. [E01.src_pkt_rate]
3. The connection state is 'SF' (established and terminated), which is common in both benign (71.75% share, E01.benign_share_conn_state) and flood (88.29% share, E01.class_profile_conn_state) flows, reducing specificity. [E01.benign_share_conn_state, E01.class_profile_conn_state]

## Security interpretation

1. The traffic could represent a UDP flood attack, given high packet rates and the use of port 3478 (common in flood attacks, E01.class_profile_dst_port). [E04.CAPEC-486#p1, E01.class_profile_dst_port]
2. However, the benign share of UDP traffic and port 3478 (43.69% and 12.56% respectively, E01.benign_share_proto, E01.class_profile_dst_port) complicates attribution. [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.benign_share_proto, E01.class_profile_dst_port]

## Alternative explanations

1. Benign UDP traffic (e.g., VoIP, IoT, or legacy protocols) using port 3478 (common for STUN/TURN services, E01.class_profile_dst_port).

## Uncertainty

Conflicting evidence exists: while the detector predicts flood (score 0.5289, E02.prediction) and high packet rate (E01.src_pkt_rate) aligns with flood mechanisms, benign UDP traffic and port 3478 (E01.benign_share_proto, E01.class_profile_dst_port) reduce confidence. The SHAP contributions (E03.shap_src_pkt_rate, E03.shap_duration) are weak (-0.024 to 0.1103), and the benign percentile for packet rate (8.8%, E01.src_pkt_rate) is low but not definitive. The decision is uncertain due to insufficient differentiation between benign and malicious traffic profiles.

## Limitations

1. Lack of HTTP/TCP traffic (E01.http_trans_depth, E01.is_GET_mthd) limits context for non-web-based attacks.
2. No evidence of connection rejection (conn_state REJ, E05.ZEEK-CONN-STATE-REJ#p1) or sustained high-volume traffic beyond this single connection (E01.duration).

## Recommended response

Monitor for repeated or escalated UDP traffic on port 3478. If no further activity is observed, classify as benign; otherwise, investigate further with additional context (e.g., network segmentation, endpoint logs).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261215T001414-cf8dd4-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261215T001414-cf8dd4-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkt_rate | `INV-20261215T001414-cf8dd4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 4.795, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 41.4, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261215T001414-cf8dd4-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261215T001414-cf8dd4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.CAPEC-486#p1 | `INV-20261215T001414-cf8dd4-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261215T001414-cf8dd4-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T001414-cf8dd4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15053 prompt + 1330 completion tokens, 33.57 s total (0.464 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.