# Incident report: case C146309

- Investigation ID: `INV-20261215T203354-c81b09` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits HTTP GET method usage (is_GET_mthd=1) with a value above the 95th percentile of benign flows (E01.is_GET_mthd). [E01.is_GET_mthd]
2. The traffic has an HTTP error status (http_status_error=1) with a value above the 95th percentile of benign flows (E01.http_status_error). [E01.http_status_error]
3. The traffic shows file transfers with 459 bytes (files_total_bytes=459) above the 95th percentile of benign flows (E01.files_total_bytes). [E01.files_total_bytes]

## Security interpretation

1. The observed HTTP error status and file transfers indicate a potential HTTP DoS attack (CAPEC-469) where the attacker floods the web application with requests (E04.CAPEC-469#p1). [E04.CAPEC-469#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The HTTP error status could be a legitimate response from a web application (e.g., 404 Not Found), but the combination with file transfers suggests malicious activity.

## Uncertainty

The connection state 'SF' (Synchronized) is consistent with normal web traffic, but the HTTP error status and file transfers are unusual for benign flows (E01.history_flags). The evidence does not confirm the attack's intent, but the high confidence score (0.9996) supports the web class prediction (E02.score_web).

## Limitations

1. The connection state 'SF' is not fully explained by the available security knowledge (E01.history_flags).

## Recommended response

Block the HTTP traffic to the target port 80 (E01.dst_port) to prevent further exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261215T203354-c81b09-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261215T203354-c81b09-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203354-c81b09-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261215T203354-c81b09-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 13654 prompt + 3250 completion tokens, 66.58 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.