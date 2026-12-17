# Incident report: case C114204

- Investigation ID: `INV-20261213T212501-b16495` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows HTTP service with connection state SF (E01.record) and HTTP status error (E01.http_status_error) indicating potential misconfiguration or malicious payload delivery (E03.shap_http_status_error). [E01.record, E01.http_status_error, E03.shap_http_status_error]
2. The model predicts web with high confidence (0.9996) due to HTTP GET method (E01.is_GET_mthd) and file transfer (E01.files_total_bytes) exceeding benign thresholds (E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E01.is_GET_mthd, E01.files_total_bytes, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. This traffic aligns with HTTP DoS (CAPEC-469) where the attacker uses HTTP to flood a web application, though the low packet count suggests a targeted attack rather than a flood (E04.CAPEC-469#p1). [E04.CAPEC-469#p1, E01.record]

## Alternative explanations

1. The traffic could be legitimate web activity with high data transfer, but the HTTP status error and model prediction indicate potential misconfiguration or malicious intent.

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) confirms normal establishment, but the HTTP status error (E01.http_status_error) and high file transfer (E01.files_total_bytes) suggest possible exploitation of web vulnerabilities (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). Confidence is high due to model score (E02.score_web) and SHAP contributions (E03.shap_http_status_error).

## Limitations

1. The model's prediction may not distinguish between legitimate web traffic and malicious activity without additional context.

## Recommended response

Investigate the HTTP status error and file transfer for signs of cross-site scripting (XSS) exploitation (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T212501-b16495-T01` | observation | {"record_id": "C114204", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.http_status_error | `INV-20261213T212501-b16495-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261213T212501-b16495-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1301, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261213T212501-b16495-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T212501-b16495-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261213T212501-b16495-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261213T212501-b16495-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261213T212501-b16495-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 26555 prompt + 5326 completion tokens, 108.8 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.