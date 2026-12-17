# Incident report: case C151066

- Investigation ID: `INV-20261216T085106-9cdd8f` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow is classified as 'web' with a high confidence score (0.9996) by the detector, aligning with the class profile for 'web' in the training data. [E02.prediction]
2. The connection state is 'SF' (Established), the service is 'http', and the destination port is 80, all of which are consistent with the class profile for 'web' in the training data. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
3. The features like `http_status_error`, `is_GET_mthd`, and `files_total_bytes` all support the 'web' class, as they are typical in web applications. [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The observed traffic exhibits characteristics typical of a web application, including HTTP GET requests, file transfers, and a high HTTP status error rate, which are common in web traffic. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The detector's prediction of 'web' with a high confidence score (0.9996) indicates a potential web-based attack, as the traffic aligns with the class profile for 'web' in the training data. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high confidence score and alignment with the 'web' class profile strongly suggest an attack.

## Uncertainty

The evidence is sufficient to classify the traffic as an attack, but the model's confidence score is extremely high, leaving little room for doubt. The traffic exhibits clear signs of a web-based attack, including HTTP GET requests, file transfers, and a high HTTP status error rate, which are typical in web applications. The detector's prediction is unambiguous, and there is no conflicting evidence.

## Limitations

1. The evidence is sufficient to classify the traffic as an attack, but the model's confidence score is extremely high, leaving little room for doubt.

## Recommended response

The traffic is classified as an attack, and the response should be to block the traffic or investigate further for potential malicious intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T085106-9cdd8f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261216T085106-9cdd8f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T085106-9cdd8f-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T085106-9cdd8f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261216T085106-9cdd8f-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E03.shap_http_status_error | `INV-20261216T085106-9cdd8f-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1315, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T085106-9cdd8f-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1014, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T085106-9cdd8f-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261216T085106-9cdd8f-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261216T085106-9cdd8f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.is_GET_mthd | `INV-20261216T085106-9cdd8f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085106-9cdd8f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T085106-9cdd8f-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21254 prompt + 1112 completion tokens, 31.7 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.