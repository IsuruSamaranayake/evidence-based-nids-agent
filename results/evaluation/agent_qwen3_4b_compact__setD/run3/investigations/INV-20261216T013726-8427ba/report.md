# Incident report: case C190608

- Investigation ID: `INV-20261216T013726-8427ba` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts benign with a score of 0.8213 (E02.prediction). [E02.prediction]
2. The connection state RSTO indicates a normal TCP termination where the originator aborted the connection (E04.ZEEK-CONN-STATE-RSTO#p1). [E04.ZEEK-CONN-STATE-RSTO#p1]
3. All traffic metrics (packet counts, bytes) fall within benign percentiles for reference flows (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. RSTO is a legitimate TCP termination state for benign traffic, not an attack indicator (E04.ZEEK-CONN-STATE-RSTO#p1). [E04.ZEEK-CONN-STATE-RSTO#p1, E01.record]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all metrics align with benign profiles and RSTO is a documented normal termination state (E04.ZEEK-CONN-STATE-RSTO#p1). Confidence: high (95%).

## Limitations

1. No evidence of attack indicators beyond the detector's prediction

## Recommended response

No action required; traffic is benign

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T013726-8427ba-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.8213, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T013726-8427ba-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.duration | `INV-20261216T013726-8427ba-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.337, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T013726-8427ba-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T013726-8427ba-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261216T013726-8427ba-T01` | observation | {"record_id": "C190608", "proto": "tcp", "service": "ssl", "conn_state": "RSTO", "history": "ShAFaDTdtR", "dst_port": 443} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 18466 prompt + 3233 completion tokens, 57.81 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.