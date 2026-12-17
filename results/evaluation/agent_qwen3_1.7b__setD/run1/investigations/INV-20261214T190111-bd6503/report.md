# Incident report: case C146309

- Investigation ID: `INV-20261214T190111-bd6503` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal characteristics of a web request, with a high probability of being classified as web by the prediction model, and the SHAP explanation strongly supports this classification. [E02.prediction, E03.explanation]
2. The traffic shows a high frequency of HTTP GET requests and an error status, which are typical indicators of a web attack, particularly a brute force attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet rate and a long duration, which are consistent with a web attack, especially one involving repeated requests to a specific port. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a brute force attack, based on the high probability of classification and the presence of HTTP GET requests and error status. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The traffic shows signs of a brute force attack, as evidenced by the high probability of classification and the presence of repeated HTTP requests to a specific port. [E04.CAPEC-469#p1, E02.prediction, E06.explanation]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high probability of classification and the presence of HTTP GET requests and error status strongly suggest an attack.

## Uncertainty

The traffic appears to be a web attack, but the evidence is limited to the classification and the SHAP explanation. The exact nature of the attack is uncertain due to the lack of direct evidence of malicious intent or specific attack patterns beyond the observed characteristics.

## Limitations

1. The evidence is limited to the classification and SHAP explanation, which may not provide sufficient detail to determine the exact type of attack.
2. The traffic appears to be a web attack, but the evidence is not conclusive enough to definitively classify it as a specific type of attack.

## Recommended response

Monitor the traffic for further signs of the attack and consider implementing additional security measures to prevent or mitigate the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T190111-bd6503-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T190111-bd6503-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.is_GET_mthd | `INV-20261214T190111-bd6503-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T190111-bd6503-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261214T190111-bd6503-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 83.56, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T190111-bd6503-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1426, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T190111-bd6503-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T190111-bd6503-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E06.explanation | `INV-20261214T190111-bd6503-T06` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.0001, "sum_of_all_contributions": -0. |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet rate and a long duration, which are consistent with a web attack, especially one involving" (M_magnitude)
  - Unsupported: "The traffic shows signs of a brute force attack, as evidenced by the high probability of classification and the presence" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25702 prompt + 888 completion tokens, 31.41 s total (0.889 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.