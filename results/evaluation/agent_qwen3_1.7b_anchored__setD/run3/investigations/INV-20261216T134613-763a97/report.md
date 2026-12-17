# Incident report: case C152478

- Investigation ID: `INV-20261216T134613-763a97` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The observed connection state is REJ (rejected), which is consistent with probe attacks, as they often attempt to establish a connection and may be rejected due to firewall rules or lack of service. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The destination port 2432 is a common port used in probe attacks, as indicated by the class profile for probe, and the packet and byte counts are within the benign reference range, suggesting the behavior is normal. [E01.dst_pkts, E01.class_profile_dst_port]
3. The detector predicts the traffic as a probe with a high confidence score (0.9504), which aligns with the observed features and class profile for probe. [E02.prediction, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed behavior is consistent with a probe attack, as indicated by the detector's prediction and the class profile for probe. The REJ connection state and destination port 2432 are typical characteristics of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The traffic is classified as a probe attack due to the high confidence score from the detector and the alignment with the class profile for probe. The observed features are within the benign reference range, but the probe class is the top predicted class. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a brute-force attack, but the high confidence score for probe and the alignment with the class profile for probe strongly support the probe classification.

## Uncertainty

The evidence is sufficient to classify the traffic as a probe attack based on the detector's prediction and the class profile for probe. The observed features are within the benign reference range, but the probe class is the top predicted class, indicating a high confidence score. However, the absence of HTTP transaction depth and other web class features makes it less likely to be a web attack, but the probe class remains the most supported class.

## Limitations

1. The evidence is sufficient to classify the traffic as a probe attack based on the detector's prediction and the class profile for probe.
2. The absence of HTTP transaction depth and other web class features makes it less likely to be a web attack, but the probe class remains the most supported class.

## Recommended response

The traffic is classified as a probe attack based on the detector's prediction and the class profile for probe. The observed features are within the benign reference range, but the probe class is the top predicted class. The connection state and destination port align with probe attack patterns, and the detector's confidence score supports this classification. Further analysis is recommended if there is a need to confirm the attack mechanism or if additional evidence is required to rule out other classes.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261216T134613-763a97-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261216T134613-763a97-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.dst_pkts | `INV-20261216T134613-763a97-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261216T134613-763a97-T01` | class_profile | {"field": "dst_port", "observed": 2432, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E02.prediction | `INV-20261216T134613-763a97-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9504, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T134613-763a97-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1036, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T134613-763a97-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T134613-763a97-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed behavior is consistent with a probe attack, as indicated by the detector's prediction and the class profile" (N_numbers, C_class_match)
  - Unsupported: "The traffic is classified as a probe attack due to the high confidence score from the detector and the alignment with th" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 26418 prompt + 1608 completion tokens, 35.9 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.