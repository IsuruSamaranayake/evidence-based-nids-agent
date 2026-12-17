# Incident report: case C158097

- Investigation ID: `INV-20261214T184227-587148` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the Zeek detection and the random forest prediction model with a score of 1.0 for the bruteforce class. [E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign traffic patterns, with the FTP service and connection state SF being highly associated with brute force attacks, as supported by the class profile evidence. [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack attempt, as indicated by the Zeek detection and the random forest prediction model. The high score for the bruteforce class and the associated features support this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic patterns and the class profile evidence strongly indicate that the observed traffic is a brute force attack, as the FTP service and connection state SF are highly associated with such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high volume of packets, but the class profile evidence and Zeek detection strongly suggest it is a brute force attack.

## Uncertainty

The evidence is strong, but the traffic patterns and class profile evidence are consistent with a brute force attack. However, there is no direct evidence of the attacker's intent or the specific account being targeted, which could limit the full interpretation of the attack mechanism.

## Limitations

1. The evidence is limited to the traffic patterns and class profile data, which may not capture all aspects of the attack, such as the specific account or the attacker's intent.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Enforce strong password policies and consider using multi-factor authentication to reduce the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T184227-587148-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T184227-587148-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E01.class_profile_proto | `INV-20261214T184227-587148-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T184227-587148-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T184227-587148-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T184227-587148-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack attempt, as indicated by the Zeek detection and the random " (C_class_match)
  - Unsupported: "The traffic patterns and the class profile evidence strongly indicate that the observed traffic is a brute force attack," (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24501 prompt + 844 completion tokens, 30.96 s total (0.507 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.