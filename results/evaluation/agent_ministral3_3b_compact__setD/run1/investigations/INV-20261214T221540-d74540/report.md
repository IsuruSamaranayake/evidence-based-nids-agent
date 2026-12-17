# Incident report: case C124842

- Investigation ID: `INV-20261214T221540-d74540` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign traffic patterns, as documented in Zeek Conn::Info (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The packet counts (2 packets each way) and payload byte volumes (80 src_bytes, 64 dst_bytes) are within the benign 5-95% percentile ranges (E01.src_pkts, E01.dst_bytes, E01.src_bytes). [E01.src_pkts, E01.dst_bytes, E01.src_bytes]
3. The UDP protocol usage (proto= [E01.record, E01.benign_share_proto]
4. The destination port 3478, while commonly used for STUN/TURN services, does not exhibit suspicious volume or interaction patterns in this single flow (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic behaviour is consistent with normal UDP-based peer-to-peer or VoIP communication, supported by the benign SHAP contributions (E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_hist_resp_d). [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_hist_resp_d]
2. The lack of high-volume traffic (e.g., >100 packets or >1000 bytes) and absence of connection rejection (conn_state REJ) rules out DoS flooding (E04.ZEEK-CONN-STATE-REJ#p1, E05.ATTACK-T1498.001#p1). [E04.ZEEK-CONN-STATE-REJ#p1, E05.ATTACK-T1498.001#p1, E01.src_pkts, E01.src_bytes]

## Alternative explanations

1. A potential probe (class score 0.0044) could involve UDP port 3478, but probes typically require more packets (e.g., SYN/ACK sequences) or longer interactions (E01.class_profile_proto, E01.class_profile_conn_state).

## Uncertainty

No conflicting evidence exists, but the detector’s classification relies on a single short flow. A larger dataset or additional context (e.g., application-layer inspection) could refine confidence further.

## Limitations

1. Single-flow analysis may miss multi-stage or layered attacks.
2. UDP-specific features (e.g., port 3478) alone are insufficient for attack classification.

## Recommended response

Monitor for repeated or extended flows on port 3478, but no immediate action is required for this isolated event.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T221540-d74540-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T221540-d74540-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T221540-d74540-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T221540-d74540-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T221540-d74540-T01` | observation | {"record_id": "C124842", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T221540-d74540-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261214T221540-d74540-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E05.CAPEC-486#p1 | `INV-20261214T221540-d74540-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T221540-d74540-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_duration | `INV-20261214T221540-d74540-T03` | explanation | {"feature": "duration", "value": 0.3261, "contribution": 0.1215, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261214T221540-d74540-T03` | explanation | {"feature": "src_pkt_rate", "value": 6.115, "contribution": 0.1071, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261214T221540-d74540-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0474, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T221540-d74540-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The lack of high-volume traffic (e.g., >100 packets or >1000 bytes) and absence of connection rejection (conn_state REJ)" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11726 prompt + 1283 completion tokens, 31.26 s total (0.477 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.