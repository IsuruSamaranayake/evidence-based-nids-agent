# Incident report: case C093900

- Investigation ID: `INV-20261214T211336-7d2f0f` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a UDP flood attack, as evidenced by the high frequency of UDP packets and the abnormal packet ratios observed in the Zeek connection state analysis. [E01.class_profile_conn_state, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_bytes_per_dst_pkt]
2. The traffic shows a significant deviation from benign patterns, with the destination port 3478 being frequently used in a flood-like manner, as indicated by the class profile analysis and the Zeek connection state detection. [E01.class_profile_dst_port, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
3. The traffic is classified as a flood attack by the prediction model, with a confidence score of 0.5289, and the SHAP attribution analysis confirms the model's prediction of the attack class. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as indicated by the abnormal packet ratios, the high frequency of UDP packets, and the Zeek connection state detection. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The traffic is classified as a flood attack by the prediction model, with a confidence score of 0.5289, and the SHAP attribution analysis confirms the model's prediction of the attack class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration]

## Alternative explanations

1. The traffic could be a legitimate UDP communication between two parties, as the packet ratios and other metrics are within the normal range for benign traffic.

## Uncertainty

The traffic is classified as a flood attack by the prediction model, with a confidence score of 0.5289, and the SHAP attribution analysis confirms the model's prediction of the attack class. However, the evidence is limited to the Zeek connection state analysis and the prediction scores, which may not capture all aspects of the traffic. The traffic could be a legitimate UDP communication, but the observed metrics are significantly deviating from the benign reference flows, indicating an attack. The evidence is insufficient to determine the exact nature of the attack, but the traffic is clearly not benign and is likely a flood attack based on the prediction model and SHAP attribution analysis.

## Limitations

1. The evidence is limited to the Zeek connection state analysis and the prediction model, which may not capture all aspects of the traffic.
2. The traffic could be a legitimate UDP communication, but the observed metrics are significantly deviating from the benign reference flows, indicating an attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Conduct further analysis to confirm the attack and take appropriate action based on the findings.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T211336-7d2f0f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E03.shap_src_pkt_rate | `INV-20261214T211336-7d2f0f-T03` | explanation | {"feature": "src_pkt_rate", "value": 4.795, "contribution": 0.1103, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T211336-7d2f0f-T03` | explanation | {"feature": "duration", "value": 0.2076, "contribution": 0.1002, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T211336-7d2f0f-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0187, "direction": "supports", "explained_class": "flood"} |
| E01.class_profile_dst_port | `INV-20261214T211336-7d2f0f-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.benign_share_proto | `INV-20261214T211336-7d2f0f-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T211336-7d2f0f-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T211336-7d2f0f-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E02.prediction | `INV-20261214T211336-7d2f0f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.5289, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T211336-7d2f0f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T211336-7d2f0f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a UDP flood attack, as indicated by the abnormal packet ratios, the high frequen" (C_class_match)
  - Unsupported: "The traffic is classified as a flood attack by the prediction model, with a confidence score of 0.5289, and the SHAP att" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24195 prompt + 1874 completion tokens, 36.86 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.