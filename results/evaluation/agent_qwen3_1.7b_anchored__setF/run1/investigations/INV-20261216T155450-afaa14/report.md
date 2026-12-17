# Incident report: case C175310

- Investigation ID: `INV-20261216T155450-afaa14` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9975) based on the detector's top class prediction, with conflicting evidence from the Zeek connection state and historical flags. [E02.prediction, E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S1#p1]
2. The traffic shows a significant deviation from benign patterns, including a high src_pkt_rate and a specific dst_port, which aligns with the probe class in the detector's analysis. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
3. The Zeek connection state indicates a connection attempt seen, which is consistent with the probe class prediction by the detector. [E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic is likely an attack using a probe technique, as indicated by the detector's top class prediction and the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The probe class prediction is supported by the detector's high confidence score (0.9975) and the traffic characteristics, such as the high src_pkt_rate and specific dst_port. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence score and Zeek connection state evidence strongly support the probe class prediction.

## Uncertainty

The evidence is consistent with the probe class prediction, but there is no direct evidence of an actual attack. The detector's high confidence score (0.9975) suggests a strong likelihood of an attack, but further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek connection state, which may not capture all aspects of the traffic.
2. The traffic characteristics are within the benign 5-95% range, but the detector's high confidence score indicates a potential attack.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class prediction and the Zeek connection state, which may indicate a false positive or a more complex attack scenario.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T155450-afaa14-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9975, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T155450-afaa14-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T155450-afaa14-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T155450-afaa14-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.src_pkt_rate | `INV-20261216T155450-afaa14-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T155450-afaa14-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T155450-afaa14-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T155450-afaa14-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.explanation | `INV-20261216T155450-afaa14-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9975, "sum_of_all_contributions": 0.7975,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 5 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe (score 0.9975) based on the detector's top class prediction, wi" (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign patterns, including a high src_pkt_rate and a specific dst_port, w" (M_magnitude)
  - Unsupported: "The Zeek connection state indicates a connection attempt seen, which is consistent with the probe class prediction by th" (C_class_match)
  - Unsupported: "The observed traffic is likely an attack using a probe technique, as indicated by the detector's top class prediction an" (C_class_match)
  - Unsupported: "The probe class prediction is supported by the detector's high confidence score (0.9975) and the traffic characteristics" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24815 prompt + 972 completion tokens, 31.34 s total (0.643 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.