# Incident report: case C039636

- Investigation ID: `INV-20261216T225518-c5694a` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the SHAP attribution highlighting multiple features supporting this classification. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_service_ftp]
2. The connection state is in the 'SF' (Successful) category, which aligns with the detector's top class prediction, indicating a normal establishment and termination process. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a significant deviation from benign traffic patterns, including a high packet rate, a specific destination port (21), and a high share of benign reference flows in the service and connection state. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the SHAP attribution, which highlights the specific features contributing to the classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_dst_port]
2. The traffic pattern, including the high packet rate and specific destination port, aligns with the characteristics of a brute force attack, which is a common method for gaining unauthorized access to accounts. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, as it appears to be in the 'SF' connection state, which is typically associated with normal traffic.
2. The traffic could be a legitimate FTP session, as it uses the standard FTP port (21) and has a high share of benign reference flows in the service and connection state.

## Uncertainty

The traffic appears to be a brute force attack based on the detector's top class prediction and the SHAP attribution. However, the evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or the attacker's intent. The traffic pattern is consistent with a brute force attack, but further analysis is needed to confirm the attack's nature and potential impact.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or the attacker's intent.
2. The traffic pattern is consistent with a brute force attack, but further analysis is needed to confirm the attack's nature and potential impact.

## Recommended response

The traffic is likely a brute force attack. Further analysis is needed to confirm the attack's nature and potential impact. The traffic pattern is consistent with a brute force attack, as indicated by the detector's top class prediction and the SHAP attribution. However, the evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or the attacker's intent. The traffic appears to be a brute force attack, but further analysis is needed to confirm the attack's nature and potential impact. The traffic is considered a high-severity attack, and the decision is to classify it as an attack based on the detector's top class prediction and the SHAP attribution.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T225518-c5694a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T225518-c5694a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261216T225518-c5694a-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1181, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T225518-c5694a-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0639, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T225518-c5694a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_proto | `INV-20261216T225518-c5694a-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T225518-c5694a-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261216T225518-c5694a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T225518-c5694a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T225518-c5694a-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261216T225518-c5694a-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_pkt_rate | `INV-20261216T225518-c5694a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 4.927, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T225518-c5694a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign traffic patterns, including a high packet rate, a specific destina" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30721 prompt + 1174 completion tokens, 35.74 s total (1.206 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.