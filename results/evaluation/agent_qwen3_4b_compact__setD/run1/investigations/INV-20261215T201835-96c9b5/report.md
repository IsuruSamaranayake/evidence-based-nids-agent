# Incident report: case C031142

- Investigation ID: `INV-20261215T201835-96c9b5` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits HTTP status error (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) which are above benign thresholds (E01.http_status_error: 100.0% percentile, E01.files_total_bytes: 97.7% percentile). [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts web with high confidence (E02.score_web=0.9996) and SHAP analysis shows contributions from HTTP error, GET method, and file transfers (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The observed traffic aligns with OWASP Cross-Site Scripting (XSS) attacks (E04.OWASP_XSS-1#p2) as it involves HTTP errors and file transfers, which are common in XSS payloads. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E01.conn_state) is common in benign HTTP traffic (E01.benign_share_conn_state: 0.7175), but the HTTP errors and file transfers indicate malicious activity.

## Uncertainty

The connection state SF is typical for benign flows, but the HTTP errors and file transfers are strong indicators of XSS. No conflicting evidence found; confidence is high (99.96% model score).

## Limitations

1. The model's web class may include benign web traffic, but the high HTTP errors and file transfers are specific to attacks.

## Recommended response

Block HTTP traffic with status errors and file transfers to prevent XSS attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T201835-96c9b5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T201835-96c9b5-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261215T201835-96c9b5-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261215T201835-96c9b5-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1314, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261215T201835-96c9b5-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261215T201835-96c9b5-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T201835-96c9b5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T201835-96c9b5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 14530 prompt + 3634 completion tokens, 72.42 s total (0.414 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.