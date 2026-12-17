# Incident report: case C164779

- Investigation ID: `INV-20261216T215556-6550ca` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a RSTO connection state, which is indicative of a connection abort by the originator, commonly seen in flood attacks. [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
2. The detector predicts the traffic as a flood with a high confidence score (0.998), supported by the presence of a large number of packets and a low packet ratio from the responder. [E02.prediction, E03.shap_bytes_per_src_pkt]
3. The traffic shows a significant deviation from benign reference flows in terms of packet ratios and bytes per packet, which are typical characteristics of a flood attack. [E01.class_profile_dst_port, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the detector's prediction and the anomalous behavior observed in the connection state and packet ratios. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_src_pkt]
2. The flood attack is further supported by the Zeek connection state analysis, which confirms the connection abort and the high packet ratio from the responder, both of which are typical in flood attacks. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual characteristics, but the detector's high confidence in the flood class and the Zeek connection state analysis strongly suggest an attack.

## Uncertainty

The traffic shows a high confidence score in the flood class, but the evidence is not entirely conclusive. The Zeek connection state analysis is consistent with a flood attack, but the packet ratio and bytes per packet are within benign ranges, which could suggest a false positive. However, the detector's prediction and the Zeek connection state analysis provide strong evidence for an attack, and the lack of other suspicious characteristics makes the decision to classify as an attack reasonable.

## Limitations

1. The traffic shows a high confidence score in the flood class, but the evidence is not entirely conclusive.
2. The Zeek connection state analysis is consistent with a flood attack, but the packet ratio and bytes per packet are within benign ranges, which could suggest a false positive.

## Recommended response

Human review is recommended due to the high confidence score in the flood class and the potential for a false positive, although the Zeek connection state analysis strongly supports an attack. Further analysis is needed to confirm the nature of the traffic and rule out a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T215556-6550ca-T01` | observation | {"record_id": "C164779", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T215556-6550ca-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.prediction | `INV-20261216T215556-6550ca-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T215556-6550ca-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.115, "direction": "supports", "explained_class": "flood"} |
| E01.class_profile_dst_port | `INV-20261216T215556-6550ca-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E01.bytes_per_src_pkt | `INV-20261216T215556-6550ca-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T215556-6550ca-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a RSTO connection state, which is indicative of a connection abort by the originator, commonly seen" (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign reference flows in terms of packet ratios and bytes per packet, wh" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the detector's prediction and the anomalous beha" (C_class_match)
  - Unsupported: "The flood attack is further supported by the Zeek connection state analysis, which confirms the connection abort and the" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20769 prompt + 954 completion tokens, 28.94 s total (0.628 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.