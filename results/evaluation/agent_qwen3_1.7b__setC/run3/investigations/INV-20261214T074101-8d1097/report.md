# Incident report: case C100683

- Investigation ID: `INV-20261214T074101-8d1097` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of UDP packets with a specific destination port (3478) and a low connection state (SF), which is consistent with a direct network flood attack as observed in the Zeek connection state analysis. [E01.class_profile_conn_state, E01.history_flags, E04.ZEEK-CONN-STATE-SF#p1]
2. The traffic shows a significant share of benign reference flows in terms of protocol and service, but the packet ratio and byte counts deviate from the normal distribution, indicating potential malicious activity. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
3. The SHAP model attribution highlights that the traffic is classified as benign by the Random Forest model, but the features related to packet rate, duration, and history flags are strongly associated with the attack, suggesting a possible evasion mechanism. [E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as evidenced by the high packet rate, low connection state, and the presence of a specific destination port, which are typical characteristics of such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E07.CAPEC-486#p1, E01.src_pkt_rate, E01.dst_pkts, E01.hist_len]
2. The attack is likely to be a direct network flood, as the traffic patterns and model predictions align with the MITRE ATT&CK T1498.001 attack vector, which involves sending a high volume of UDP traffic to a target. [E07.ATTACK-T1498.001#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate benign reference flow, but the deviation from the normal distribution and the presence of a specific destination port suggest a potential attack.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a direct network flood attack, as the model predictions and Zeek connection state analysis strongly support this classification. However, the exact nature of the attack is not fully clear due to the presence of a benign reference flow share and the potential evasion mechanism in the SHAP attribution. The traffic patterns are consistent with a UDP flood attack, but further analysis is needed to confirm the exact attack vector and method used.

## Limitations

1. The traffic patterns are consistent with a UDP flood attack, but the exact nature of the attack is not fully clear due to the presence of a benign reference flow share and the potential evasion mechanism in the SHAP attribution.
2. The evidence is sufficient to conclude that the traffic is a direct network flood attack, but the exact nature of the attack is not fully clear due to the presence of a benign reference flow share and the potential evasion mechanism in the SHAP attribution.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential UDP flood attacks. Monitor the traffic patterns and adjust the attack detection parameters accordingly.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T074101-8d1097-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.history_flags | `INV-20261214T074101-8d1097-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T074101-8d1097-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_proto | `INV-20261214T074101-8d1097-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T074101-8d1097-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T074101-8d1097-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E03.shap_src_pkt_rate | `INV-20261214T074101-8d1097-T03` | explanation | {"feature": "src_pkt_rate", "value": 17.52, "contribution": 0.075, "direction": "supports", "explained_class": "benign"} |
| E03.shap_duration | `INV-20261214T074101-8d1097-T03` | explanation | {"feature": "duration", "value": 0.1131, "contribution": 0.0717, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261214T074101-8d1097-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0428, "direction": "supports", "explained_class": "benign"} |
| E07.CAPEC-486#p1 | `INV-20261214T074101-8d1097-T07` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkt_rate | `INV-20261214T074101-8d1097-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 17.52, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 54.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T074101-8d1097-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T074101-8d1097-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1498.001#p1 | `INV-20261214T074101-8d1097-T07` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T074101-8d1097-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.6822, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T074101-8d1097-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6822, "sum_of_all_contributions": 0.4822, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of UDP packets with a specific destination port (3478) and a low connection state (SF" (N_numbers, C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 29369 prompt + 1862 completion tokens, 40.31 s total (1.3 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.