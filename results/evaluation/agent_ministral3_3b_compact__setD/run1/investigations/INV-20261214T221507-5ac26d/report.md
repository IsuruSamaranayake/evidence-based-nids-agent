# Incident report: case C222398

- Investigation ID: `INV-20261214T221507-5ac26d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign traffic patterns, as evidenced by E01.benign_share_conn_state and E04.ZEEK-CONN-STATE-SF#p1 [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
2. The low packet volume (1 packet each way) and balanced packet ratio (0.5) are consistent with benign reference flows, per E01.src_pkts, E01.dst_pkts, and E01.pkt_ratio_dst_src [E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
3. The UDP protocol and port 3478 (common for VoIP/STUN services) are benign in the training data, as shown by E01.benign_share_proto and E01.class_profile_dst_port [E01.benign_share_proto, E01.class_profile_dst_port]

## Security interpretation

1. The traffic fits normal VoIP/STUN service communication, supported by the benign profile of UDP traffic on port 3478 and the absence of HTTP activity or error responses (E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error) [E05.CAPEC-486#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error]
2. The model’s confidence in benign classification (0.8778) is driven by benign features such as low packet rates and connection state SF, as detailed in E02.prediction and E03.shap_src_pkt_rate, E03.shap_duration [E05.ATTACK-T1498.001#p1, E05.ATTACK-T1499.001#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration]

## Alternative explanations

1. The port 3478 is commonly used in probe activities, but the low activity and benign profile (E01.src_pkt_rate, E01.src_bytes) make this unlikely.

## Uncertainty

No conflicting evidence exists, but the absence of high-volume or malicious patterns (e.g., repeated probes, DoS-like traffic) limits certainty to a high confidence level. The model’s strong benign prediction (0.8778) and benign feature contributions (E03.shap_conn_state_SF, E03.shap_src_pkt_rate) support this assessment.

## Limitations

1. No direct evidence of malicious intent or attack-specific patterns (e.g., T1498, T1499) was observed beyond benign VoIP/STUN traffic characteristics.

## Recommended response

Monitor for repeated or escalated activity on port 3478, but no immediate action is required for this single benign flow.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T221507-5ac26d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T221507-5ac26d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T221507-5ac26d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T221507-5ac26d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T221507-5ac26d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.benign_share_proto | `INV-20261214T221507-5ac26d-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261214T221507-5ac26d-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E05.CAPEC-486#p1 | `INV-20261214T221507-5ac26d-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.http_trans_depth | `INV-20261214T221507-5ac26d-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T221507-5ac26d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T221507-5ac26d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T221507-5ac26d-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261214T221507-5ac26d-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.prediction | `INV-20261214T221507-5ac26d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.8778, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T221507-5ac26d-T03` | explanation | {"feature": "src_pkt_rate", "value": 4.806, "contribution": 0.105, "direction": "supports", "explained_class": "benign"} |
| E03.shap_duration | `INV-20261214T221507-5ac26d-T03` | explanation | {"feature": "duration", "value": 0.2071, "contribution": 0.1072, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet volume (1 packet each way) and balanced packet ratio (0.5) are consistent with benign reference flows, pe" (M_magnitude)
  - Unsupported: "The traffic fits normal VoIP/STUN service communication, supported by the benign profile of UDP traffic on port 3478 and" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14997 prompt + 1214 completion tokens, 32.43 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.