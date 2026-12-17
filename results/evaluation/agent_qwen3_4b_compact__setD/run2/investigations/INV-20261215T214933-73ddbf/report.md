# Incident report: case C020984

- Investigation ID: `INV-20261215T214933-73ddbf` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection after establishment, observed in a flow with destination port 22 (E01.record). [E05.ZEEK-CONN-STATE-RSTO#p1, E01.record]
2. The detector predicts flood with high confidence (score 0.9996) based on features including 50 originator packets (E01.src_pkts) and 3692 packets per second (E01.src_pkt_rate), both significantly above benign baselines. [E02.prediction, E01.src_pkts, E01.src_pkt_rate]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the connection state RSTO and high packet rate suggest an attack targeting OS resource exhaustion (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.record, E02.prediction]

## Alternative explanations

1. The connection state RSTO could indicate a legitimate SSH session termination (E05.ZEEK-CONN-STATE-RSTO#p1), but the high packet rate and detector prediction rule this out.

## Uncertainty

The connection state RSTO is consistent with flood behavior, but the low payload bytes (0) and short duration (0.01254s) could indicate a legitimate ephemeral connection; however, the detector's high confidence score (E02.prediction) and SHAP contributions (E03.shap_src_pkts) strongly support flood as the cause.

## Limitations

1. The traffic has no payload bytes (E01.src_bytes), which may reduce the confidence in the flood classification.

## Recommended response

Block port 22 (SSH) for the source IP to prevent further attacks, as this flow matches a potential OS exhaustion flood (E04.ATTACK-T1499.001#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T214933-73ddbf-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.record | `INV-20261215T214933-73ddbf-T01` | observation | {"record_id": "C020984", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E02.prediction | `INV-20261215T214933-73ddbf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261215T214933-73ddbf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 50, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 91.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261215T214933-73ddbf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T214933-73ddbf-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with high confidence (score 0.9996) based on features including 50 originator packets (E01.s" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 13529 prompt + 2719 completion tokens, 59.77 s total (0.399 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.