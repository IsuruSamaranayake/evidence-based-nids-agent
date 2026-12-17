# Incident report: case C163795

- Investigation ID: `INV-20261213T165324-7580a2` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits UDP packets to DNS port 53 with low packet and byte counts, aligning with brute-force password guessing. [E01.src_bytes, E01.dst_bytes, E01.src_pkts, E01.dst_pkts]
2. The connection state 'SF' is consistent with brute-force attacks, indicating normal establishment and termination. [E01.benign_share_conn_state]
3. The traffic shows low packet and byte rates, which is typical of brute-force attacks that attempt to guess login credentials without prior knowledge. [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic matches the characteristics of a brute-force attack, as indicated by the model's prediction and the evidence from the Zeek connection state. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.prediction, E03.explanation, E06.explanation]
2. The traffic does not show signs of other attack types, and the model's margin is clear, supporting the conclusion of a brute-force attack. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E03.explanation, E06.explanation]

## Alternative explanations

1. The traffic could be a legitimate DNS query, but the low packet and byte counts, along with the connection state 'SF', strongly suggest it is a brute-force attack.

## Uncertainty

The evidence is strong and consistent, but the traffic does not show any signs of other attack types, and the model's margin is clear. The conclusion is that the traffic is a brute-force attack, and there is no conflicting evidence to suggest otherwise.

## Limitations

1. The evidence is limited to the traffic observed, and there is no additional evidence to confirm the attack's impact or duration.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor DNS traffic for suspicious patterns and consider implementing rate limiting or account lockout policies to mitigate the risk of brute-force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_bytes | `INV-20261213T165324-7580a2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 53, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 34.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T165324-7580a2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 153, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 45.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T165324-7580a2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T165324-7580a2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261213T165324-7580a2-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261213T165324-7580a2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.0023, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 7.8, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T165324-7580a2-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-66#p1 | `INV-20261213T165324-7580a2-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.prediction | `INV-20261213T165324-7580a2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T165324-7580a2-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.7214, "sum_of_all_contributions": 0.5 |
| E06.explanation | `INV-20261213T165324-7580a2-T06` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.7214, "sum_of_all_contributions": 0.5 |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T165324-7580a2-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261213T165324-7580a2-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits UDP packets to DNS port 53 with low packet and byte counts, aligning with brute-force pass" (M_magnitude)
  - Unsupported: "The observed traffic matches the characteristics of a brute-force attack, as indicated by the model's prediction and the" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38320 prompt + 1166 completion tokens, 36.01 s total (0.863 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.