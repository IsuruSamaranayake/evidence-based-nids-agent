# Incident report: case C019984

- Investigation ID: `INV-20261216T005823-7cf13e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C019984 exhibits HTTP status error (1) and file transfer (459 bytes) above benign percentiles, as evidenced by E01.http_status_error and E01.files_total_bytes. [E01.http_status_error, E01.files_total_bytes]
2. The detector classifies this flow as web with 99.96% confidence, supported by E02.score_web and E02.prediction. [E02.score_web, E02.prediction]

## Security interpretation

1. This behavior aligns with web-based attacks such as XSS exploitation, as indicated by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2) and the presence of HTTP errors. [E04.OWASP_XSS-1#p2, E01.http_status_error]

## Alternative explanations

1. The connection state SF (normal establishment) suggests benign activity, but the high file transfer and HTTP errors indicate potential exploitation attempts.

## Uncertainty

The flow's HTTP error status (E01.http_status_error) could be a legitimate response, but the model's high confidence in web class (E02.score_web) and SHAP contributions (E03.shap_http_status_error) indicate a higher likelihood of attack than benign behavior.

## Limitations

1. The connection state SF is normal, but the HTTP error status and file transfers are atypical for benign traffic.

## Recommended response

Investigate the HTTP error status and file transfers for potential XSS exploitation attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T005823-7cf13e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T005823-7cf13e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T005823-7cf13e-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.prediction | `INV-20261216T005823-7cf13e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T005823-7cf13e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 13909 prompt + 2959 completion tokens, 52.57 s total (0.398 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.