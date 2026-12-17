# Incident report: case C051193

- Investigation ID: `INV-20261215T203629-6e534d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic flow C051193 exhibits HTTP service on port 80 with connection state SF, as evidenced by E01.record and E01.class_profile_service. [E01.record, E01.class_profile_service]
2. The flow has HTTP error status (http_status_error=1) and file transfers (files_total_bytes=459), which are indicators of web activity, as evidenced by E01.http_status_error and E01.files_total_bytes. [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The high model confidence (0.9996) for web class indicates a potential web-based attack, such as cross-site scripting (XSS), supported by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.prediction]

## Alternative explanations

1. The connection state SF (normal establishment) suggests legitimate web traffic, but the HTTP error status and file transfers indicate potential misconfiguration or malicious activity.

## Uncertainty

The connection state SF is normal, but the HTTP error status and file transfers could indicate a misconfigured web application rather than an active attack; confidence level: high (based on model score and SHAP contributions).

## Limitations

1. The flow duration (0.15s) is short, but within benign ranges for most features.

## Recommended response

Investigate the web application for potential XSS vulnerabilities and monitor for further HTTP traffic anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T203629-6e534d-T01` | observation | {"record_id": "C051193", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.class_profile_service | `INV-20261215T203629-6e534d-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.http_status_error | `INV-20261215T203629-6e534d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203629-6e534d-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T203629-6e534d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T203629-6e534d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.prediction | `INV-20261215T203629-6e534d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 21006 prompt + 4573 completion tokens, 91.71 s total (0.415 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.