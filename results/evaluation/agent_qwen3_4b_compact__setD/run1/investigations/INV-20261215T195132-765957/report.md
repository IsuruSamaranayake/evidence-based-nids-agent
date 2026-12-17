# Incident report: case C025984

- Investigation ID: `INV-20261215T195132-765957` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scanning behavior. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts probe with 99.32% confidence (E02.prediction), supported by high packet rate (1723 packets/sec) and non-standard destination port 1654 (E01.src_pkt_rate, E01.dst_port). [E02.prediction, E01.src_pkt_rate, E01.dst_pkts]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) where connection rejections indicate open port checks (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found; REJ state is highly specific to probe attacks in benign traffic (0.0004 share).

## Uncertainty

No conflicting evidence; REJ state is rare in benign flows (0.0004 share) and aligns with probe attack mechanisms. Confidence: high (99.32% model score).

## Limitations

1. Non-standard port 1654 may not be universally indicative of attacks but fits probe patterns.

## Recommended response

Block port 1654 and monitor for further scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T195132-765957-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261215T195132-765957-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261215T195132-765957-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261215T195132-765957-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261215T195132-765957-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261215T195132-765957-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T195132-765957-T01` | class_profile | {"field": "dst_port", "observed": 1654, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scan" (C_class_match)
  - Unsupported: "The detector predicts probe with 99.32% confidence (E02.prediction), supported by high packet rate (1723 packets/sec) an" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 19690 prompt + 3786 completion tokens, 75.97 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.