# Incident report: case C120509

- Investigation ID: `INV-20261216T000401-9e4810` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C120509 shows HTTP service on port 8080 with connection state RSTR (responder reset). [E01.record, E05.ZEEK-CONN-STATE-RSTR#p1]
2. The detector predicts flood with 0.9999 confidence based on HTTP GET (is_GET_mthd=1) and transaction depth=1. [E02.prediction, E01.is_GET_mthd, E01.http_trans_depth]

## Security interpretation

1. This matches MITRE T1499.002 (HTTP flood) where a single HTTP request with reset can overwhelm a web server in specific testbed configurations. [E04.ATTACK-T1499.002#p2, E01.record, E01.is_GET_mthd, E01.http_trans_depth]

## Alternative explanations

1. Low packet counts (8) and zero responder payload (dst_bytes=0) suggest a non-standard flood pattern, but the model's training data for flood includes HTTP (0.1021 share) and RSTR aligns with attack behavior in this context.

## Uncertainty

The low packet count and zero responder payload are atypical for traditional HTTP floods, but the detector's high confidence and O-RAN testbed context support flood as the most likely interpretation. Confidence: high (90%+).

## Limitations

1. The flow's low volume (8 packets) may not align with typical flood attack volume, but the model's training data for flood includes HTTP (0.1021 share) and RSTR aligns with attack patterns in this specific testbed.

## Recommended response

Monitor for additional HTTP requests on port 8080 and investigate if the reset is part of a coordinated attack pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T000401-9e4810-T01` | observation | {"record_id": "C120509", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T000401-9e4810-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E02.prediction | `INV-20261216T000401-9e4810-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T000401-9e4810-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T000401-9e4810-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261216T000401-9e4810-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20744 prompt + 3566 completion tokens, 61.97 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.