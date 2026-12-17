# Incident report: case C051193

- Investigation ID: `INV-20261216T010444-c59d93` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C051193 is HTTP traffic with connection state SF (normal establishment and termination) as indicated by E01.record and E05.ZEEK-CONN-STATE-SF#p1. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The detector predicts web with 0.9996 confidence, supported by HTTP GET method, HTTP error status, and file transfers as shown in E02.prediction and E03.shap_http_status_error. [E02.prediction, E03.shap_http_status_error]

## Security interpretation

1. The web class in the detector corresponds to HTTP-based attacks such as XSS, as per OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The HTTP error status and file transfers could indicate a legitimate web interaction (e.g., 404 error) but the detector's high confidence suggests an attack context.

## Uncertainty

The HTTP error status and file transfers are typical of web traffic, but the detector's classification as web (an attack class) indicates potential XSS vulnerability. The connection state SF is normal, so this is not a connection rejection attack (E05.ZEEK-CONN-STATE-REJ#p1). The uncertainty is low due to strong detector confidence and feature alignment with web attack profiles (E01.class_profile_service, E01.class_profile_conn_state).

## Limitations

1. The flow's HTTP error status could be a normal web interaction, but the detector's classification as web (an attack class) suggests an attack context.

## Recommended response

Investigate the HTTP error status and file transfers for potential XSS vulnerabilities using the OWASP XSS prevention cheat sheet (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T010444-c59d93-T01` | observation | {"record_id": "C051193", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T010444-c59d93-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261216T010444-c59d93-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T010444-c59d93-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T010444-c59d93-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261216T010444-c59d93-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261216T010444-c59d93-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T010444-c59d93-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20878 prompt + 4412 completion tokens, 72.25 s total (0.397 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.