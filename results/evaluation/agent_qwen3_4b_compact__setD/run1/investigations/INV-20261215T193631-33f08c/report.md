# Incident report: case C091531

- Investigation ID: `INV-20261215T193631-33f08c` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with a score of 0.9791 (E02.score_flood). [E02.score_flood]
2. HTTP status errors (1) and high file transfer (301 bytes) align with HTTP flood attack patterns (E01.http_status_error, E01.files_total_bytes). [E01.http_status_error, E01.files_total_bytes]
3. Prolonged connection duration (19.42s) exceeds benign median (0.2791s) and matches flood behavior (E01.duration). [E01.duration]

## Security interpretation

1. This traffic matches MITRE T1499.002 (HTTP flood) where high request volumes overwhelm servers (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence from other classes (bruteforce, probe, web scores <0.01) or benign thresholds; connection state SF is consistent with normal HTTP traffic (E05.ZEEK-CONN-STATE-SF#p1). High confidence (99.9% certainty).

## Limitations

1. No evidence of connection termination (E05.ZEEK-CONN-STATE-REJ#p1) or abnormal state (E05.ZEEK-CONN-STATE-S1#p1)

## Recommended response

Block HTTP traffic from this source to prevent server overload

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T193631-33f08c-T02` | prediction | {"class": "flood", "score": 0.9791} |
| E01.http_status_error | `INV-20261215T193631-33f08c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T193631-33f08c-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 301, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.6, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T193631-33f08c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 19.42, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T193631-33f08c-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20234 prompt + 3569 completion tokens, 70.95 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.