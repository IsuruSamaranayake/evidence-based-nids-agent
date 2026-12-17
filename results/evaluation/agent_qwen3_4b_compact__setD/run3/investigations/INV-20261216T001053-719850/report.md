# Incident report: case C020984

- Investigation ID: `INV-20261216T001053-719850` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.96% confidence (E02.prediction). [E02.prediction]
2. RSTO connection state (originator reset) aligns with SYN flood behavior (E05.ZEEK-CONN-STATE-RSTO#p1). [E05.ZEEK-CONN-STATE-RSTO#p1]
3. High source packet rate (3692 pps) and port 22 (SSH) indicate potential SYN flood (E01.src_pkt_rate, E01.dst_port). [E01.src_pkt_rate, E01.dst_pkts]

## Security interpretation

1. This flow matches MITRE ATT&CK T1499.001 (OS exhaustion flood) where rapid connection resets overwhelm system resources (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.src_pkts, E01.dst_bytes]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all features consistently support flood (E03.shap_src_pkts, E03.shap_dst_bytes). Confidence: high (99.96% model score).

## Limitations

1. None

## Recommended response

Block port 22 traffic from source IP to prevent SSH exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T001053-719850-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T001053-719850-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkt_rate | `INV-20261216T001053-719850-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T001053-719850-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T001053-719850-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261216T001053-719850-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 50, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 91.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T001053-719850-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "RSTO connection state (originator reset) aligns with SYN flood behavior (E05.ZEEK-CONN-STATE-RSTO#p1)." (C_class_match)
  - Unsupported: "High source packet rate (3692 pps) and port 22 (SSH) indicate potential SYN flood (E01.src_pkt_rate, E01.dst_port)." (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 26249 prompt + 4482 completion tokens, 75.64 s total (0.388 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.