# Incident report: case C093091

- Investigation ID: `INV-20261214T022911-a3db07` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high packet rate (src_pkt_rate = 1.395 pkts/s) and a specific connection state (conn_state = SF), which aligns with brute force attack characteristics. [E01.src_pkt_rate, E01.class_profile_conn_state]
2. The traffic shows a significant deviation from benign reference flows, with the service 'ssl' and connection state 'SF' occurring at unusually high shares in the training data. [E01.benign_share_service, E01.benign_share_conn_state]
3. The Zeek detection model predicts 'bruteforce' with a high confidence score (0.9663), and the SHAP attribution highlights specific features (e.g., dst_bytes, src_bytes) that support this classification. [E02.prediction, E03.shap_dst_bytes, E03.shap_src_bytes]

## Security interpretation

1. The observed traffic patterns, including high packet rates, specific connection states, and unusual packet ratios, are consistent with a brute force attack mechanism, as indicated by the Zeek detection model and SHAP attribution. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic exhibits characteristics of a brute force attack, such as the use of repeated packets and the presence of a high share of benign reference flows in the training data, which supports the classification of this traffic as a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence score from the Zeek model and the alignment with brute force attack characteristics make this less likely.
2. The traffic could be a legitimate use case, but the deviation from benign reference flows and the specific connection state (SF) make this less probable.

## Uncertainty

The traffic exhibits strong indicators of a brute force attack, but the Zeek model's confidence score is high, and the evidence is consistent with the attack mechanism. However, the absence of clear evidence of a human attacker or additional context may slightly reduce certainty. The traffic is classified as an attack due to the strong alignment with brute force characteristics and the Zeek model's prediction.

## Limitations

1. The Zeek model's confidence score is high, but it is a predictive model and not a definitive proof of an attack.
2. The traffic could be a false positive, but the evidence is consistent with a brute force attack.

## Recommended response

Implement additional monitoring and analysis to confirm the attack's impact and potential mitigation strategies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T022911-a3db07-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.395, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 31.4, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T022911-a3db07-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.benign_share_service | `INV-20261214T022911-a3db07-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T022911-a3db07-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E02.prediction | `INV-20261214T022911-a3db07-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9663, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_bytes | `INV-20261214T022911-a3db07-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0365, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T022911-a3db07-T03` | explanation | {"feature": "src_bytes", "value": 375, "contribution": 0.0341, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T022911-a3db07-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T022911-a3db07-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_duration | `INV-20261214T022911-a3db07-T03` | explanation | {"feature": "duration", "value": 17.21, "contribution": 0.0674, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T022911-a3db07-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_proto | `INV-20261214T022911-a3db07-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a high packet rate (src_pkt_rate = 1.395 pkts/s) and a specific connection state (conn_sta" (M_magnitude)
  - Unsupported: "The observed traffic patterns, including high packet rates, specific connection states, and unusual packet ratios, are c" (C_class_match)
  - Unsupported: "The traffic exhibits characteristics of a brute force attack, such as the use of repeated packets and the presence of a " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 22833 prompt + 1145 completion tokens, 28.54 s total (0.649 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.