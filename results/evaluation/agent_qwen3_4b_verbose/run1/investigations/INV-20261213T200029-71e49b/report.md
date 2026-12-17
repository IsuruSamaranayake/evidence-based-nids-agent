# Incident report: case C114204

- Investigation ID: `INV-20261213T200029-71e49b` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts class web with 99.96% confidence (E02.score_web). [E02.score_web]
2. The flow exhibits HTTP status error (1) and file transfer (459 bytes) consistent with web attack indicators (E01.http_status_error, E01.files_total_bytes). [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. This traffic aligns with HTTP DoS (CAPEC-469) where an attacker floods a web application with requests, indicated by the HTTP status error and file transfer (E04.CAPEC-469#p1, E01.http_status_error). [E04.CAPEC-469#p1, E01.http_status_error]

## Alternative explanations

1. Legitimate web traffic with HTTP errors (e.g., 404) is possible, but the high file transfer (459 bytes) and HTTP status error suggest an attack attempt.

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal traffic, but the HTTP status error and file transfer are atypical for benign flows (E01.http_status_error, E01.files_total_bytes). The model's high confidence (99.96%) suggests this is a web attack, though the exact attack mechanism is not confirmed without more context.

## Limitations

1. The model's prediction does not specify the exact attack type beyond 'web' (e.g., XSS vs. DoS).

## Recommended response

Investigate the HTTP status error and file transfer to determine if this is a legitimate web error or an attack attempt (e.g., XSS or HTTP DoS).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261213T200029-71e49b-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.http_status_error | `INV-20261213T200029-71e49b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T200029-71e49b-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261213T200029-71e49b-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 25100 prompt + 4484 completion tokens, 97.98 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.