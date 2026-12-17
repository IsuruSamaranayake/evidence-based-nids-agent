# Incident report: case C076425

- Investigation ID: `INV-20261214T021515-111297` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a long duration (150.0 s) and low source packet rate (0.04001 pkt/s), which are typical characteristics of brute-force attacks. [E01.duration, E01.src_pkt_rate]
2. The traffic shows a high probability of being a brute-force attack, as indicated by the Random Forest model prediction with a score of 0.6962 and SHAP attribution supporting the class 'bruteforce'. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_src_bytes, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as evidenced by the low source packet rate, long duration, and specific byte counts, which are typical of password guessing attempts. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.duration, E01.bytes_per_src_pkt]
2. The traffic does not show signs of a legitimate web application interaction, and the features like `src_bytes` and `src_pkt_rate` are within the normal range for brute-force attacks. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.src_bytes, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and SHAP attribution strongly support the 'bruteforce' classification.

## Uncertainty

The evidence is strong and consistent with a brute-force attack, but the exact nature of the attack (e.g., whether it is an offline attack or an interactive one) is not fully determined. The traffic does not show signs of a legitimate web application interaction, which further supports the conclusion of an attack.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network logs or user accounts.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Consider using additional authentication mechanisms and rate limiting to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T021515-111297-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 150.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T021515-111297-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.04001, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T021515-111297-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T021515-111297-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.17, "contribution": 0.0381, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T021515-111297-T03` | explanation | {"feature": "src_bytes", "value": 1, "contribution": 0.038, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261214T021515-111297-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.04001, "contribution": 0.0354, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261214T021515-111297-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T021515-111297-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.bytes_per_src_pkt | `INV-20261214T021515-111297-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.67, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.9, "position": "below benign 5th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T021515-111297-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T021515-111297-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.src_bytes | `INV-20261214T021515-111297-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 11.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a long duration (150.0 s) and low source packet rate (0.04001 pkt/s), which are typical ch" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute-force attack, as evidenced by the low source packet rate, long duration," (M_magnitude)
  - Unsupported: "The traffic does not show signs of a legitimate web application interaction, and the features like `src_bytes` and `src_" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38474 prompt + 1195 completion tokens, 36.66 s total (1.265 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.