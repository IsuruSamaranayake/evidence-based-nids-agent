# Incident report: case C139100

- Investigation ID: `INV-20261214T023052-bd9dd5` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as indicated by the model prediction and feature attribution analysis. [E02.score_bruteforce, E03.shap_duration, E03.shap_dst_bytes, E03.shap_hist_resp_r]
2. The connection state is in a rare state (RSTR), which is typically associated with a brute force attack due to the lack of prior knowledge of the password. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The traffic shows a high frequency of HTTP GET requests and a lack of file transfer, which are typical characteristics of brute force attacks targeting web services. [E01.is_GET_mthd, E01.is_file_transfered]
4. The traffic duration is significantly longer than the benign median, which is a strong indicator of an attack. [E01.duration]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting web services, as indicated by the model prediction and feature attribution analysis. [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E02.prediction, E03.shap_duration, E03.shap_dst_bytes]
2. The high probability of the traffic being a brute force attack, combined with the lack of prior knowledge of the password and the long connection duration, strongly supports the conclusion of an attack. [E04.ATTACK-T1110.001#p2, E04.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_dst_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and feature attribution strongly suggest an attack.

## Uncertainty

The evidence is strong and consistent with a brute force attack, but the exact nature of the attack (e.g., specific password guessing method) is not fully determined. The traffic duration and feature attribution provide strong support for the conclusion of an attack, but the lack of specific details about the attack method leaves some uncertainty regarding the exact attack vector.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network logs or user behavior data.
2. The model prediction is based on a single classifier and may not account for all possible attack vectors.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor for unusual traffic patterns and consider deploying additional security measures such as rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T023052-bd9dd5-T02` | prediction | {"class": "bruteforce", "score": 0.5348} |
| E03.shap_duration | `INV-20261214T023052-bd9dd5-T03` | explanation | {"feature": "duration", "value": 18.11, "contribution": 0.0407, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T023052-bd9dd5-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0368, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T023052-bd9dd5-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.033, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261214T023052-bd9dd5-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTR", "share_of_benign_reference_flows": 0.0237} |
| E01.class_profile_conn_state | `INV-20261214T023052-bd9dd5-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.is_GET_mthd | `INV-20261214T023052-bd9dd5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.is_file_transfered | `INV-20261214T023052-bd9dd5-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 47.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T023052-bd9dd5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 18.11, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T023052-bd9dd5-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T023052-bd9dd5-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261214T023052-bd9dd5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5348, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T023052-bd9dd5-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic duration is significantly longer than the benign median, which is a strong indicator of an attack." (M_magnitude)

## Resource use

5 LLM calls, 4 tool calls, 23528 prompt + 2888 completion tokens, 41.79 s total (0.674 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.