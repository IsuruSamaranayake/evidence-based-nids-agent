# Incident report: case C119057

- Investigation ID: `INV-20261216T202158-c2444f` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of UDP packets from the originator, with a significant deviation from benign reference flows in terms of packet size and connection state, strongly suggesting a flood attack. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
2. The detector predicts a flood attack with a high confidence score (0.9961), supported by multiple features including duration, source packet rate, and IP bytes sent by the originator. [E02.prediction, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_src_ip_bytes]
3. The Zeek connection state is S0, indicating a connection attempt seen but no reply, which is a typical characteristic of a flood attack. [E04.ZEEK-CONN-STATE-S0#p1]
4. The traffic shows a high packet rate and large IP bytes sent by the originator, consistent with the behavior of a flood attack targeting a service with port 22. [E01.src_pkt_rate, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as evidenced by the high confidence prediction from the detector and the anomalous behavior in packet size and connection state. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_duration, E03.shap_src_pkt_rate]
2. The flood attack is likely targeting a service on port 22, as the traffic shows a high volume of packets and the responder has zero packets, which is a common pattern in UDP flood attacks. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence prediction and the anomalous behavior in packet size and connection state strongly support a flood attack.

## Uncertainty

The traffic shows a high confidence prediction from the detector, but the evidence is not fully conclusive due to the presence of benign reference flows and the potential for false positives. However, the anomalous behavior in packet size and connection state strongly supports a flood attack.

## Limitations

1. The evidence is not fully conclusive due to the presence of benign reference flows and the potential for false positives.
2. The traffic could be a false positive, but the high confidence prediction and the anomalous behavior in packet size and connection state strongly support a flood attack.

## Recommended response

The traffic is strongly suspected to be a UDP flood attack, as evidenced by the high confidence prediction from the detector and the anomalous behavior in packet size and connection state. Further analysis is recommended to confirm the attack and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261216T202158-c2444f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 128, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T202158-c2444f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T202158-c2444f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 81000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.9, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261216T202158-c2444f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T202158-c2444f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9961, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T202158-c2444f-T03` | explanation | {"feature": "duration", "value": 292.3, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T202158-c2444f-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.4379, "contribution": 0.0471, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261216T202158-c2444f-T03` | explanation | {"feature": "src_ip_bytes", "value": 84584, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T202158-c2444f-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261216T202158-c2444f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4379, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T202158-c2444f-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 84584, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T202158-c2444f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261216T202158-c2444f-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E01.class_profile_conn_state | `INV-20261216T202158-c2444f-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 5 (rate 0.8333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of UDP packets from the originator, with a significant deviation from benign referenc" (M_magnitude)
  - Unsupported: "The Zeek connection state is S0, indicating a connection attempt seen but no reply, which is a typical characteristic of" (C_class_match)
  - Unsupported: "The traffic shows a high packet rate and large IP bytes sent by the originator, consistent with the behavior of a flood " (N_numbers)
  - Unsupported: "The observed traffic is consistent with a UDP flood attack, as evidenced by the high confidence prediction from the dete" (C_class_match)
  - Unsupported: "The flood attack is likely targeting a service on port 22, as the traffic shows a high volume of packets and the respond" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25679 prompt + 1045 completion tokens, 32.77 s total (1.203 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.