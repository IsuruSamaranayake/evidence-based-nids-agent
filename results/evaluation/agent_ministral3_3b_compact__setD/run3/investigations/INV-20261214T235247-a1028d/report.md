# Incident report: case C019984

- Investigation ID: `INV-20261214T235247-a1028d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP on port 80 with a normal state 'SF' (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits HTTP GET requests, error statuses, and file transfer activity (459 bytes) above the benign 95th percentile (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes). [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The observed HTTP GET method, error statuses, and file transfer activity align with web-based activities such as script injection or data retrieval, potentially indicative of a web application interaction (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes, E03.shap_http_status_error, E03 [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The detector’s high confidence (0.9996) in classifying this traffic as 'web' is supported by the model’s attribution of HTTP-specific features, despite benign reference flows allowing some of these features (E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd). [E04.CAPEC-469#p1, E02.prediction, E03.explanation, E03.shap_http_status_error]

## Alternative explanations

1. While benign flows can include HTTP GET requests and file transfers, the combination of HTTP error statuses and file transfer activity above the benign 95th percentile suggests atypical or malicious activity (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes).

## Uncertainty

Low uncertainty due to strong detector prediction (0.9996) and clear HTTP-based features, but the exact nature of the attack (e.g., XSS, data exfiltration) cannot be definitively determined without deeper inspection or context. The benign reference allows some HTTP features, but the combination of error statuses and file transfers is atypical for benign flows (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes).

## Limitations

1. The model’s SHAP values describe *model* attribution, not the real-world cause of the traffic. No direct evidence links this to a specific attack vector (e.g., CAPEC-469 or OWASP XSS).

## Recommended response

Monitor for repeated or escalated web interactions, especially if this is part of a larger traffic pattern. Consider additional checks for suspicious payloads or anomalies in response times.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235247-a1028d-T01` | observation | {"record_id": "C019984", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235247-a1028d-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T235247-a1028d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235247-a1028d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T235247-a1028d-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235247-a1028d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235247-a1028d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-469#p1 | `INV-20261214T235247-a1028d-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T235247-a1028d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T235247-a1028d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261214T235247-a1028d-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1368, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15017 prompt + 1200 completion tokens, 32.7 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.