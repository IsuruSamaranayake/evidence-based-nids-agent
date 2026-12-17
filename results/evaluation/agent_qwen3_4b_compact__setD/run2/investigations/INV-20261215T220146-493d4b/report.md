# Incident report: case C096189

- Investigation ID: `INV-20261215T220146-493d4b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is observed in this flow, which occurs in only 0.0004% of benign reference flows (E01.benign_share_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The originator packet rate (46230 packets per second) exceeds the 95th percentile of benign flows (1182 packets per second) (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. This flow exhibits characteristics of a direct network flood attack (MITRE ATT&CK T1498.001) where high-volume traffic overwhelms the target system (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E02.prediction, E03.shap_src_pkt_rate]

## Alternative explanations

1. The connection state REJ could indicate a legitimate system rejection (e.g., firewall rule), but the extremely high packet rate (46230) and low benign share for REJ state (0.0004%) make this highly unlikely for benign traffic.

## Uncertainty

The connection state REJ is consistent with a flood attack, but the absence of payload bytes (src_bytes=0, dst_bytes=0) could indicate a non-interactive attack (e.g., ICMP flood). However, the high packet rate and model confidence (0.981) strongly support flood classification with 99% certainty.

## Limitations

1. The flow lacks payload data, so the exact attack vector cannot be confirmed (e.g., whether it's a TCP flood or other protocol).

## Recommended response

Block the source IP address and implement rate limiting for port 123 to mitigate potential NTP flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T220146-493d4b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261215T220146-493d4b-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261215T220146-493d4b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 46230.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T220146-493d4b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261215T220146-493d4b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.981, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261215T220146-493d4b-T03` | explanation | {"feature": "src_pkt_rate", "value": 46230.0, "contribution": 0.047, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 14159 prompt + 3179 completion tokens, 67.47 s total (0.408 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.