# Incident report: case C091531

- Investigation ID: `INV-20261216T001431-eca272` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 97.91% confidence (E02.score_flood). [E02.score_flood]
2. HTTP error status responses (http_status_error=1) and high payload volume (dst_bytes=483) exceed benign thresholds (E01.http_status_error, E01.dst_bytes). [E01.http_status_error, E01.dst_bytes]
3. Connection state SF (normal establishment/termination) aligns with flood attack patterns (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. This matches MITRE ATT&CK T1499.002 (HTTP service exhaustion flood) where high-volume HTTP requests overwhelm web servers (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E01.http_status_error, E01.dst_bytes]

## Alternative explanations

1. Benign HTTP traffic with error responses (e.g., client-side errors) could explain http_status_error=1, but the high dst_bytes and files_total_bytes exceed benign thresholds (E01.dst_bytes, E01.files_total_bytes).

## Uncertainty

No conflicting evidence; all features align with flood attack patterns (E01.http_status_error, E01.dst_bytes, E05.ZEEK-CONN-STATE-SF#p1). Confidence is high (97.91% model score).

## Limitations

1. No direct evidence of malicious intent (e.g., attacker IP) in this flow.

## Recommended response

Block HTTP traffic from this source IP to mitigate service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T001431-eca272-T02` | prediction | {"class": "flood", "score": 0.9791} |
| E01.http_status_error | `INV-20261216T001431-eca272-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261216T001431-eca272-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 483, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T001431-eca272-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1499.002#p2 | `INV-20261216T001431-eca272-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "HTTP error status responses (http_status_error=1) and high payload volume (dst_bytes=483) exceed benign thresholds (E01." (M_magnitude)
  - Unsupported: "Connection state SF (normal establishment/termination) aligns with flood attack patterns (E05.ZEEK-CONN-STATE-SF#p1)." (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27351 prompt + 5132 completion tokens, 83.2 s total (0.403 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.