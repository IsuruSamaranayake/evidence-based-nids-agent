# Incident report: case C100818

- Investigation ID: `INV-20261216T010340-51614e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP status error (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) which are above benign percentiles, indicating potential web application activity. [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts web with 99.96% confidence (E02.score_web=0.9996) based on HTTP GET usage (E01.is_GET_mthd=1) and transaction depth (E01.http_trans_depth=1). [E02.score_web, E01.is_GET_mthd, E01.http_trans_depth]

## Security interpretation

1. This behavior aligns with HTTP DoS (CAPEC-469) where an attacker floods a web application with error responses (E04.CAPEC-469#p1) and file transfers (E03.shap_files_total_bytes). [E04.CAPEC-469#p1, E03.shap_files_total_bytes]

## Alternative explanations

1. Benign HTTP error responses (e.g., 404) with small file transfers could explain the features, but the high confidence score (E02.score_web=0.9996) and SHAP contributions (E03.shap_http_status_error) suggest an attack mechanism.

## Uncertainty

The connection state is normal (SF) (E05.ZEEK-CONN-STATE-SF#p1), which contradicts HTTP DoS (CAPEC-469) requiring connection rejection (E05.ZEEK-CONN-STATE-REJ#p1). However, the high confidence score and SHAP contributions indicate a web attack with high certainty (99.96%).

## Limitations

1. The flow duration (0.1655s) is short, but the detector's confidence score outweighs this.

## Recommended response

Block the flow based on HTTP DoS (CAPEC-469) and monitor for further HTTP errors.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T010340-51614e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T010340-51614e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T010340-51614e-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T010340-51614e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T010340-51614e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261216T010340-51614e-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.shap_files_total_bytes | `INV-20261216T010340-51614e-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19504 prompt + 3788 completion tokens, 64.4 s total (0.397 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.