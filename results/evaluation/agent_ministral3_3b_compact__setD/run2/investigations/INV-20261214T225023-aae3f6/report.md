# Incident report: case C077225

- Investigation ID: `INV-20261214T225023-aae3f6` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a normal state 'SF' (E01.record, E05.ZEEK-CONN-STATE-SF#p1), indicating a completed HTTP transaction rather than an attack attempt. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow exceeds benign percentiles for HTTP GET method usage (98.4th percentile, E01.is_GET_mthd) and file transfer activity (97.7th percentile, E01.files_total_bytes), aligning with web traffic characteristics. [E01.is_GET_mthd, E01.files_total_bytes]
3. The detector’s high confidence (0.9996) in classifying the traffic as 'web' is supported by SHAP values for HTTP status errors, GET method, and file transfers (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The observed HTTP GET method, file transfer activity, and HTTP status error are consistent with legitimate web browsing or resource retrieval, rather than an attack mechanism like brute-force or flooding. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes, E01.http_status_error]
2. While the traffic exceeds benign percentiles for certain metrics, the connection state 'SF' and high detector confidence (0.9996) for 'web' suggest this is a benign web interaction, not an attack. [E04.CAPEC-469#p1, E01.record, E02.prediction, E01.http_trans_depth]

## Alternative explanations

1. The benign reference flow share for HTTP GET (0.0343) and file transfer metrics (0.0343) is low, but the detector’s SHAP values and high confidence score (0.9996) strongly favor web classification over other attack classes.

## Uncertainty

No conflicting evidence exists, but the benign reference share for HTTP GET and file transfer metrics is low (0.0343), which could theoretically allow misclassification if the training data was incomplete. The detector’s high confidence (0.9996) reduces uncertainty, but the lack of additional context (e.g., user behavior or domain knowledge) remains a minor consideration.

## Limitations

1. The model’s SHAP values describe *model behavior*, not the real-world cause of the traffic. External validation (e.g., manual inspection of request payloads) would be needed to confirm benign intent.

## Recommended response

Monitor the connection for repeated or anomalous activity; if no further suspicious behavior is detected, classify as benign. If this is part of a larger web traffic pattern, consider reviewing for potential misconfiguration or legitimate high-volume activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225023-aae3f6-T01` | observation | {"record_id": "C077225", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225023-aae3f6-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T225023-aae3f6-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T225023-aae3f6-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T225023-aae3f6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T225023-aae3f6-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1363, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T225023-aae3f6-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T225023-aae3f6-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225023-aae3f6-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225023-aae3f6-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T225023-aae3f6-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T225023-aae3f6-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_trans_depth | `INV-20261214T225023-aae3f6-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15002 prompt + 1229 completion tokens, 33.03 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.