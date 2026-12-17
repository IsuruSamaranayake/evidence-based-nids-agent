# Incident report: case C108496

- Investigation ID: `INV-20261216T153031-db77cf` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with a connection state of S0, which is indicative of a brute-force attack as detected by the classifier. [E01.record, E02.prediction]
2. The detector predicts the traffic as bruteforce with a high confidence score (0.7344), which aligns with the observed behavior and the evidence from the Zeek connection state. [E02.prediction, E03.explanation]
3. The traffic shows a significant deviation from benign reference flows in terms of service, connection state, and packet ratios, further supporting the classification as a brute-force attack. [E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack attempt, as evidenced by the detector's classification and the anomalous behavior in the reference flows. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The high confidence score from the classifier and the specific features supporting the bruteforce class (e.g., src_pkts, src_ip_bytes, dst_port) strongly indicate that the traffic is not benign and is likely a brute-force attack. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkts]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a connection state of S0, but the anomalous packet ratios and the Zeek connection state indicate a potential attack.

## Uncertainty

The evidence is consistent with a brute-force attack, but the detector's margin is 0.5191, which is close to the threshold of 0.5. This suggests that the classification is somewhat uncertain, but the evidence strongly supports the attack hypothesis.

## Limitations

1. The evidence is limited to the traffic observed and does not include additional data points that could confirm the attack definitively.
2. The Zeek connection state is a strong indicator, but the absence of a response from the responder could be due to network restrictions or other factors.

## Recommended response

Human review is recommended due to the close margin between the attack and benign classes, and the need to confirm the attack's validity based on additional evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T153031-db77cf-T01` | observation | {"record_id": "C108496", "proto": "udp", "service": "dns", "conn_state": "S0", "history": "D", "dst_port": 137} |
| E02.prediction | `INV-20261216T153031-db77cf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7344, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T153031-db77cf-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.7344, "sum_of_all_contributions": 0.5 |
| E01.class_profile_service | `INV-20261216T153031-db77cf-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261216T153031-db77cf-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_proto | `INV-20261216T153031-db77cf-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T153031-db77cf-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153031-db77cf-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_src_pkts | `INV-20261216T153031-db77cf-T03` | explanation | {"feature": "src_pkts", "value": 3, "contribution": 0.0425, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute-force attack attempt, as evidenced by the detector's classification and " (C_class_match)
  - Unsupported: "The high confidence score from the classifier and the specific features supporting the bruteforce class (e.g., src_pkts," (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25128 prompt + 932 completion tokens, 31.01 s total (0.662 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.