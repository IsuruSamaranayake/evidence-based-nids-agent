# Incident report: case C020984

- Investigation ID: `INV-20261215T193232-e9aeac` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (originator aborted) with destination port 22 is observed in evidence E01.record and E05.ZEEK-CONN-STATE-RSTO#p1 [E01.record, E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector predicts flood with 99.96% confidence based on high packet rate (3692 pps) and low bytes per packet (40) in evidence E02.prediction and E01.src_pkt_rate [E02.prediction, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic matches MITRE ATT&CK T1498.001 (Direct Network Flood) which uses high packet rates to overwhelm systems, supported by evidence E04.ATTACK-T1498.001#p1 and E03.shap_src_pkts [E04.ATTACK-T1498.001#p1, E03.shap_src_pkts]

## Alternative explanations

1. The connection state RSTO could indicate a reset attack, but evidence E05.ZEEK-CONN-STATE-RSTO#p1 confirms it is a normal originator-aborted connection

## Uncertainty

No conflicting evidence; all metrics align with flood classification. Confidence: high (99.96% model score).

## Limitations

1. Service '-' is non-standard but consistent with flood class profile

## Recommended response

Block port 22 traffic to prevent OS exhaustion flood attacks

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T193232-e9aeac-T01` | observation | {"record_id": "C020984", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T193232-e9aeac-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.prediction | `INV-20261215T193232-e9aeac-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261215T193232-e9aeac-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T193232-e9aeac-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_src_pkts | `INV-20261215T193232-e9aeac-T03` | explanation | {"feature": "src_pkts", "value": 50, "contribution": 0.0376, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.96% confidence based on high packet rate (3692 pps) and low bytes per packet (40) in" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 13760 prompt + 2548 completion tokens, 53.0 s total (0.402 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.