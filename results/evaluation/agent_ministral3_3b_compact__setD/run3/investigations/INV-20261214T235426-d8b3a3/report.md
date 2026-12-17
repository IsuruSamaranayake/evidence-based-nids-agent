# Incident report: case C165171

- Investigation ID: `INV-20261214T235426-d8b3a3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses HTTP (service="http") which occurs in 98.1% of web flows in the training data (E01.class_profile_service). [E01.class_profile_service]
2. The connection state is 'SF' (established and terminated), matching 99.46% of web flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
3. The presence of `is_GET_mthd=1` (HTTP GET method) and `http_status_error=1` (error status) exceeds benign thresholds and supports web traffic (E01.is_GET_mthd, E01.http_status_error). [E01.is_GET_mthd, E01.http_status_error]
4. The detector’s SHAP analysis highlights `http_trans_depth=1` and `files_total_bytes=459` as strong indicators of web activity (E03.shap_http_trans_depth, E03.shap_files_total_bytes). [E03.shap_http_trans_depth, E03.shap_files_total_bytes]

## Security interpretation

1. The observed HTTP GET method, error status, and file transfer activity align with web-based attacks such as Cross-Site Scripting (XSS) or HTTP-level Denial of Service (DoS) (E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1). [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection duration and packet counts are within benign ranges, but the HTTP-specific features (GET method, error status, and file transfer) are rare in benign flows (E01.benign_share_service, E01.is_GET_mthd).

## Uncertainty

Low uncertainty due to strong detector confidence (0.9996) and clear SHAP contributions. However, the absence of repeated connection attempts or flooding patterns limits definitive attribution to a specific attack vector (e.g., brute-force or probe).

## Limitations

1. The model’s SHAP analysis attributes features to the model’s training data, not the real-world cause of the traffic. No direct evidence of malicious intent (e.g., malicious payloads) was observed in the captured packets.

## Recommended response

Monitor for further suspicious activity, especially if this is part of a larger web traffic pattern. Consider additional inspection for malicious payloads or repeated requests if this is part of a larger attack sequence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T235426-d8b3a3-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T235426-d8b3a3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261214T235426-d8b3a3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235426-d8b3a3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_http_trans_depth | `INV-20261214T235426-d8b3a3-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0906, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T235426-d8b3a3-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235426-d8b3a3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261214T235426-d8b3a3-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.files_total_bytes | `INV-20261214T235426-d8b3a3-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15314 prompt + 1359 completion tokens, 33.96 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.