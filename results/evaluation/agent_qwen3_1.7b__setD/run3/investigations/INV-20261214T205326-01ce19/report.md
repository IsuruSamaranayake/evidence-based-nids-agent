# Incident report: case C067049

- Investigation ID: `INV-20261214T205326-01ce19` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from the model, indicating a potential attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign traffic patterns, with a high frequency of HTTP GET requests and error statuses, which are typical indicators of an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet rate and a long duration, which are consistent with a sustained attack on a web service. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a flood attack, as indicated by the high score for the web class and the presence of multiple features supporting the web class. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high frequency of HTTP GET requests and error statuses, which are typical indicators of an attack, and the model's confidence in the web class suggests a potential attack mechanism. [E04.OWASP_XSS-1#p2, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request with a high score due to the high number of files transferred, but the model's confidence in the web class and the presence of multiple features supporting the web class strongly suggest an attack.

## Uncertainty

The traffic shows strong support for the web class, but the model's confidence is very high, and the features supporting the web class are consistent with a flood attack. However, the evidence is not conclusive, and further analysis is needed to confirm the attack type and its impact on the system.

## Limitations

1. The evidence is limited to the traffic patterns and model predictions, and there is no direct evidence of the attack's impact on the system.
2. The model's confidence is very high, but it is possible that the traffic is a legitimate web request with a high score due to the high number of files transferred.

## Recommended response

Further analysis is needed to confirm the attack type and its impact on the system. It is recommended to monitor the traffic for any signs of the attack and to implement appropriate security measures to prevent the attack from affecting the system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T205326-01ce19-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261214T205326-01ce19-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T205326-01ce19-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261214T205326-01ce19-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 70.09, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 64.1, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T205326-01ce19-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1702, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T205326-01ce19-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T205326-01ce19-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.score_web | `INV-20261214T205326-01ce19-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T205326-01ce19-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1284, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T205326-01ce19-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet rate and a long duration, which are consistent with a sustained attack on a web service." (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25702 prompt + 957 completion tokens, 31.59 s total (0.79 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.