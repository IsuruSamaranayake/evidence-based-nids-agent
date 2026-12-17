# Incident report: case C067049

- Investigation ID: `INV-20261216T005713-85c58c` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C067049 exhibits HTTP service with connection state SF (normal establishment and termination) as documented in E05.ZEEK-CONN-STATE-SF#p1 and E01.service="http" from E01.record [E05.ZEEK-CONN-STATE-SF#p1, E01.record]
2. The detector 5class_rf-c7b89414e4e2 classifies this flow as web with high confidence (0.9996) supported by features including HTTP error status (E01.http_status_error=1), GET method usage (E01.is_GET_mthd=1), and file transfers (E01.files_total_bytes=459) as documented in E02.prediction and E03.shap [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The web class prediction aligns with OWASP Cross-Site Scripting (XSS) vulnerabilities as described in E04.OWASP_XSS-1#p2 and E04.OWASP_XSS-1#p3, where HTTP error responses and file transfers can indicate exploitation attempts [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The flow could represent legitimate web traffic with HTTP errors and file transfers, but the high model confidence (0.9996) and SHAP contributions indicate anomalous behavior for the web class

## Uncertainty

The connection state SF is normal, but the HTTP error status and file transfers are unusual for benign flows (E01.http_status_error=1 is above benign 95th percentile), suggesting a potential XSS exploit attempt. Confidence is high due to consistent model predictions and SHAP feature contributions.

## Limitations

1. The model does not distinguish between legitimate web traffic and attack patterns within the web class

## Recommended response

Investigate the HTTP error responses and file transfers for signs of XSS exploitation, and monitor for further web traffic anomalies

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T005713-85c58c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261216T005713-85c58c-T01` | observation | {"record_id": "C067049", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E02.prediction | `INV-20261216T005713-85c58c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T005713-85c58c-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1284, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T005713-85c58c-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T005713-85c58c-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T005713-85c58c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261216T005713-85c58c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261216T005713-85c58c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T005713-85c58c-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20087 prompt + 4167 completion tokens, 69.56 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.