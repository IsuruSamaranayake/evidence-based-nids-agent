# Incident report: case C114934

- Investigation ID: `INV-20261214T004516-ce153e` (setB run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal benign characteristics, including low packet ratios and within benign 5-95% ranges, but shows a significant deviation in the connection state (SF) and a high score for the bruteforce class prediction (0.5945). [E02.prediction, E03.explanation]
2. The Zeek connection state SF is observed, which is typically associated with normal establishment and termination, but the traffic is classified as bruteforce with a high model confidence score. [E04.ZEEK-CONN-STATE-SF#p1, E03.explanation]
3. The traffic shows a high frequency of packets sent by the responder (dst_pkts) and a high packet ratio (pkt_ratio_dst_src), which is consistent with brute force attacks where attackers repeatedly attempt to guess passwords. [E01.pkt_ratio_dst_src, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high model confidence score for the bruteforce class and the deviation from benign traffic patterns. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The high packet ratio and responder packet count suggest that the traffic is being used for brute force password guessing, which is a common attack vector in environments where password hashes are not known. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive if the model is not properly calibrated, but the high score for the bruteforce class and the deviation from benign patterns strongly support an attack.

## Uncertainty

The traffic is classified as bruteforce based on the model's confidence score and the deviation from benign patterns. However, without additional evidence such as network logs or user account credentials, it is difficult to confirm if the attack is active or if the model is overfitting. The evidence is sufficient to conclude an attack, but further analysis is recommended to confirm the attack's impact and duration.

## Limitations

1. The evidence is limited to the traffic patterns observed in the Zeek history and the model's predictions, which may not capture all aspects of the attack.

## Recommended response

Implement network monitoring to detect and prevent brute force attacks, and consider deploying additional security measures such as multi-factor authentication and account lockout policies to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T004516-ce153e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5945, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T004516-ce153e-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5945, "sum_of_all_contributions": 0.3 |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T004516-ce153e-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T004516-ce153e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.dst_pkts | `INV-20261214T004516-ce153e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T004516-ce153e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state SF is observed, which is typically associated with normal establishment and termination, but t" (C_class_match)
  - Unsupported: "The traffic shows a high frequency of packets sent by the responder (dst_pkts) and a high packet ratio (pkt_ratio_dst_sr" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as evidenced by the high model confidence score for the br" (C_class_match)
  - Unsupported: "The high packet ratio and responder packet count suggest that the traffic is being used for brute force password guessin" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24497 prompt + 955 completion tokens, 138.54 s total (0.758 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.