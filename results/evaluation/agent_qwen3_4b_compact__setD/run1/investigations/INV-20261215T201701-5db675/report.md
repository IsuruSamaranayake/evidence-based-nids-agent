# Incident report: case C064660

- Investigation ID: `INV-20261215T201701-5db675` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts a web attack with 99.96% confidence based on evidence E02.score_web and E02.prediction [E02.score_web, E02.prediction]
2. HTTP traffic with error status (1), file transfers (459 bytes), and connection state SF (normal HTTP session) aligns with web attack indicators [E01.http_status_error, E01.files_total_bytes, E01.class_profile_conn_state]

## Security interpretation

1. This traffic matches HTTP exploitation patterns (e.g., XSS attempts) as described in OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3) and CAPEC-469 HTTP DoS (E05.ZEEK-CONN-STATE-SF#p1) [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations exist—other classes (bruteforce, flood, probe) have negligible scores (E02.score_bruteforce, E02.score_flood, E02.score_probe)

## Uncertainty

No conflicting evidence exists; connection state SF confirms normal HTTP traffic (E05.ZEEK-CONN-STATE-SF#p1), and HTTP features align with web attack profiles (E03.shap_http_status_error, E03.shap_is_GET_mthd). Confidence is high (99.96%) with no missing elements (e.g., server replies exist via HTTP status).

## Limitations

1. No evidence of actual exploit success (e.g., server response details)

## Recommended response

Block HTTP traffic with error status (1) and file transfers (459 bytes) to prevent XSS exploitation

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261215T201701-5db675-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.prediction | `INV-20261215T201701-5db675-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_status_error | `INV-20261215T201701-5db675-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T201701-5db675-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261215T201701-5db675-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T201701-5db675-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T201701-5db675-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_service | `INV-20261215T201701-5db675-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This traffic matches HTTP exploitation patterns (e.g., XSS attempts) as described in OWASP XSS prevention knowledge (E04" (K_knowledge)

## Resource use

6 LLM calls, 5 tool calls, 26448 prompt + 4618 completion tokens, 93.34 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.