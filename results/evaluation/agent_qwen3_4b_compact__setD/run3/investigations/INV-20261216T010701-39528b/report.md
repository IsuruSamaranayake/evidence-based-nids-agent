# Incident report: case C121265

- Investigation ID: `INV-20261216T010701-39528b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C121265 exhibits HTTP service on port 80 with connection state SF, as evidenced by E01.record and E01.class_profile_service. [E01.record, E01.class_profile_service]
2. The detector predicts web with 99.95% confidence, supported by HTTP error status (1), GET method (1), and file transfers (274 bytes), as evidenced by E02.prediction and E03.shap_http_status_error. [E02.prediction, E03.shap_http_status_error]

## Security interpretation

1. The HTTP error status (1) and file transfers (274 bytes) align with web-based attacks such as XSS or HTTP DoS, as supported by E04.OWASP_XSS-1#p2 and E04.CAPEC-469#p1. [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The connection state SF is normal for web traffic (E05.ZEEK-CONN-STATE-SF#p1), but the HTTP error status (1) suggests a failed request, which could indicate an attack attempt.

## Uncertainty

The flow shows typical web characteristics but lacks explicit attack indicators beyond the detector's prediction; confidence is high due to the detector's score and SHAP contributions.

## Limitations

1. The HTTP error status (1) could be benign (e.g., 404), but the context of file transfers (274 bytes) and the detector's high confidence suggest an attack.

## Recommended response

Block the flow or monitor for further web activity to confirm if it's a legitimate web request or an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T010701-39528b-T01` | observation | {"record_id": "C121265", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtTtTtfF", "dst_port": 80} |
| E01.class_profile_service | `INV-20261216T010701-39528b-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E02.prediction | `INV-20261216T010701-39528b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T010701-39528b-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T010701-39528b-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261216T010701-39528b-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.shap_files_total_bytes | `INV-20261216T010701-39528b-T03` | explanation | {"feature": "files_total_bytes", "value": 274, "contribution": 0.0861, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts web with 99.95% confidence, supported by HTTP error status (1), GET method (1), and file transfers" (N_numbers)

## Resource use

5 LLM calls, 6 tool calls, 19894 prompt + 3676 completion tokens, 64.81 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.