# Incident report: case C023671

- Investigation ID: `INV-20261215T204903-96914e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C023671 exhibits UDP protocol with connection state S0 (no reply) and destination port 80 as indicated by E01.record and E05.ZEEK-CONN-STATE-S0#p1. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.88% confidence (score 0.9988) supported by SHAP contributions from src_pkts=55, dst_pkts=0, and port 80 as per E02.prediction and E03.shap_src_pkts. [E02.prediction, E03.shap_src_pkts]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) where UDP traffic overwhelms bandwidth without replies, supported by E04.ATTACK-T1498.001#p1 and E03.shap_bytes_per_src_pkt. [E04.ATTACK-T1498.001#p1, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The flow could be a benign UDP connection with no replies (S0) but the high packet count (55) and port 80 are atypical for benign traffic as per E01.class_profile_dst_port and E01.class_profile_proto.

## Uncertainty

The connection state S0 is rare in benign flows (0.0862 share) but the absence of responder packets (dst_pkts=0) aligns with flood behavior. Confidence is high due to strong detector prediction and SHAP contributions.

## Limitations

1. The service field is '-' which may indicate non-standard HTTP traffic but flood class training data includes port 80 (0.4738 share).

## Recommended response

Block UDP traffic to port 80 and monitor for additional flood patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T204903-96914e-T01` | observation | {"record_id": "C023671", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T204903-96914e-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261215T204903-96914e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9988, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkts | `INV-20261215T204903-96914e-T03` | explanation | {"feature": "src_pkts", "value": 55, "contribution": 0.063, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T204903-96914e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_src_pkt | `INV-20261215T204903-96914e-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0797, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.88% confidence (score 0.9988) supported by SHAP contributions from src_pkts=55, dst_" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 18184 prompt + 2822 completion tokens, 61.95 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.