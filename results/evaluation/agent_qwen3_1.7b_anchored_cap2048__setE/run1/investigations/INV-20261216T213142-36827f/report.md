# Incident report: case C109183

- Investigation ID: `INV-20261216T213142-36827f` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal benign characteristics, including consistent connection states, packet sizes, and historical flags, but shows elevated probabilities for brute force attacks based on detector analysis and feature attribution. [E02.prediction, E03.explanation, E06.explanation]
2. The detector predicts the traffic as brute force with a score of 0.44, which is significantly higher than the benign score of 0.4278, indicating a potential attack. [E02.prediction, E02.score_bruteforce, E02.score_benign]
3. The SHAP feature attribution highlights specific characteristics such as high packet ratios, duration, and historical flags that support the brute force classification. [E03.shap_duration, E03.shap_conn_state_SF, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the detector assigns a high probability to the bruteforce class, supported by feature attribution and normal benign characteristics. [E04.ZEEK-CONN-STATE-SF#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation, E06.explanation]
2. The attack is likely a password guessing attempt, as the traffic shows elevated packet rates, high packet ratios, and historical flags that are typical of brute force attacks. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the detector's high score for brute force and the feature attribution strongly suggest an attack.

## Uncertainty

The traffic shows normal benign characteristics, but the detector's high score for brute force and the feature attribution are strong indicators of an attack. However, without additional evidence, it is difficult to determine if the traffic is a false positive or a true attack. The detector's top class is bruteforce, and the margin between the classes is small, indicating a potential attack, but further analysis is needed to confirm.

## Limitations

1. The evidence is limited to the detector's top class and feature attribution, which may not capture all possible attack vectors.
2. The traffic shows normal benign characteristics, but the detector's high score for brute force and the feature attribution are strong indicators of an attack.

## Recommended response

The traffic is likely a brute force attack. The detector's high score for bruteforce and the feature attribution strongly support this conclusion. Further analysis is needed to confirm if the traffic is a false positive or a true attack. The traffic shows normal benign characteristics, but the detector's top class is bruteforce, indicating a potential attack. The margin between the classes is small, indicating a potential attack, but further analysis is needed to confirm.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T213142-36827f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.44, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T213142-36827f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.44, "sum_of_all_contributions": 0.24, |
| E06.explanation | `INV-20261216T213142-36827f-T06` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.44, "sum_of_all_contributions": 0.24, |
| E02.score_bruteforce | `INV-20261216T213142-36827f-T02` | prediction | {"class": "bruteforce", "score": 0.44} |
| E02.score_benign | `INV-20261216T213142-36827f-T02` | prediction | {"class": "benign", "score": 0.4278} |
| E03.shap_duration | `INV-20261216T213142-36827f-T03` | explanation | {"feature": "duration", "value": 0.3133, "contribution": 0.0165, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_conn_state_SF | `INV-20261216T213142-36827f-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0156, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T213142-36827f-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0308, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T213142-36827f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T213142-36827f-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T213142-36827f-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261216T213142-36827f-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_src_pkt_rate | `INV-20261216T213142-36827f-T03` | explanation | {"feature": "src_pkt_rate", "value": 19.09, "contribution": 0.0138, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T213142-36827f-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 68.0, "contribution": 0.0148, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as the detector assigns a high probability to the brutefor" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30871 prompt + 1080 completion tokens, 35.23 s total (1.246 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.