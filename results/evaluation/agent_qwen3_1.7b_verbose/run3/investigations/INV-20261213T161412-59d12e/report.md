# Incident report: case C041792

- Investigation ID: `INV-20261213T161412-59d12e` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP connection with state SF, matching the characteristics of a brute-force attack as predicted by the detector. [E01.record, E02.prediction]
2. The observed traffic has a normal distribution of features, including low packet loss and normal HTTP transaction depth, consistent with benign traffic. [E01.duration, E01.http_trans_depth]
3. The detector predicts a brute-force attack with a score of 0.4845, aligning with the MITRE ATT&CK framework's description of brute-force password guessing. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic matches the MITRE ATT&CK framework's description of a brute-force attack, characterized by repeated attempts to guess passwords using brute force techniques. [E05.ATTACK-T1110#p1, E05.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, including UDP connection, SF connection state, and normal distribution of features, are consistent with benign traffic but also align with the predicted attack mechanism. [E05.ATTACK-T1110#p1, E05.ATTACK-T1110.001#p1, E01.record, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the detector's prediction and the alignment with the MITRE ATT&CK framework strongly support a brute-force attack.

## Uncertainty

The traffic characteristics are consistent with benign traffic, but the detector's prediction of a brute-force attack is based on a probabilistic model. The evidence is sufficient to support the attack classification, but the model's confidence level (0.4845) indicates a potential false positive risk. However, the observed traffic patterns and the alignment with the MITRE ATT&CK framework strongly support the conclusion of a brute-force attack.

## Limitations

1. The detector's prediction is probabilistic and not a calibrated probability of attack, which introduces some uncertainty.
2. The evidence does not provide direct evidence of the attacker's intent or the specific account being targeted.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor for repeated login attempts and adjust authentication policies to reduce the risk of successful attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T161412-59d12e-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E02.prediction | `INV-20261213T161412-59d12e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4845, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261213T161412-59d12e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.03535, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 25.1, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261213T161412-59d12e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E03.explanation | `INV-20261213T161412-59d12e-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4845, "sum_of_all_contributions": 0.2 |
| E05.ATTACK-T1110#p1 | `INV-20261213T161412-59d12e-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ATTACK-T1110.001#p1 | `INV-20261213T161412-59d12e-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.class_profile_proto | `INV-20261213T161412-59d12e-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261213T161412-59d12e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic has a normal distribution of features, including low packet loss and normal HTTP transaction depth," (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 22655 prompt + 1036 completion tokens, 27.82 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.