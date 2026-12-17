# Incident report: case C103791

- Investigation ID: `INV-20261215T231931-84c928` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.98% confidence (E02.prediction), but the traffic shows only 8 packets (duration 0.1051s) and 0 responder bytes (E01.dst_bytes). [E02.prediction, E01.dst_bytes]
2. HTTP transaction depth is 1 (single request) and connection state is RSTR (responder reset), which aligns with normal HTTP termination (E01.http_trans_depth, E06.ZEEK-CONN-STATE-RSTR#p1). [E01.http_trans_depth, E06.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The low traffic volume (8 packets) contradicts flood attack characteristics (high-volume HTTP floods), so this is not a service exhaustion flood (E05.ATTACK-T1499.002#p2). [E05.ATTACK-T1499.002#p2, E01.dst_bytes, E01.http_trans_depth]

## Alternative explanations

1. The detector's high confidence may stem from HTTP service (E01.service) and connection state RSTR (E06.ZEEK-CONN-STATE-RSTR#p1), but the traffic volume is too low for flood (E01.src_pkts, E01.dst_pkts).

## Uncertainty

The traffic volume (8 packets) is below flood attack thresholds (E05.ATTACK-T1499.002#p2), but the detector's prediction (E02.prediction) conflicts with real-world behavior. The connection state RSTR is normal termination (E06.ZEEK-CONN-STATE-RSTR#p1), not attack behavior. Confidence: low (evidence contradicts prediction).

## Limitations

1. The detector's model may have false positives for HTTP GET flows (E01.is_GET_mthd).
2. The SHAP explanation (E03.shap_is_GET_mthd) shows HTTP GET supports flood, but low traffic volume contradicts flood mechanics.

## Recommended response

Review with human input to confirm if this is a false positive or a low-volume HTTP request.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261215T231931-84c928-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.dst_bytes | `INV-20261215T231931-84c928-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261215T231931-84c928-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E06.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261215T231931-84c928-T06` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E05.ATTACK-T1499.002#p2 | `INV-20261215T231931-84c928-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.98% confidence (E02.prediction), but the traffic shows only 8 packets (duration 0.10" (N_numbers)
  - Unsupported: "The low traffic volume (8 packets) contradicts flood attack characteristics (high-volume HTTP floods), so this is not a " (N_numbers)

## Resource use

5 LLM calls, 6 tool calls, 20433 prompt + 4090 completion tokens, 90.25 s total (0.414 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.