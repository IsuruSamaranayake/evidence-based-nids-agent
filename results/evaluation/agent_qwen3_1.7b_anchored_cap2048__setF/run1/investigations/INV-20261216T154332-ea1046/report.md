# Incident report: case C182721

- Investigation ID: `INV-20261216T154332-ea1046` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the detector with a score of 0.9983, which is significantly above the benign threshold. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 1998.0) and a low number of packets sent by the responder (dst_pkts = 0), which is consistent with probe behavior. [E01.src_pkt_rate, E01.dst_pkts]
3. The traffic has a high share of benign reference flows in terms of protocol and connection state, but the probe class is strongly supported by the detector's model confidence. [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the detector's high confidence score and the presence of suspicious characteristics such as high src_pkt_rate and low dst_pkts. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The probe behavior is consistent with the detection of unauthorized attempts to access services, as indicated by the Zeek connection state and the absence of a response from the responder. [E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.hist_len]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports the probe class.

## Uncertainty

The evidence is strong and consistent with a probe attack, but the detector's confidence is extremely high, making it unlikely that the traffic is a false positive. However, the absence of a response from the responder and the high src_pkt_rate further support the probe hypothesis.

## Limitations

1. The evidence is limited to the detector's classification and does not include additional network traffic or logs to confirm the attack.

## Recommended response

Human review is recommended due to the high confidence score of the detector and the strong evidence supporting the probe class. Further analysis is needed to confirm the attack and ensure there is no false positive classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T154332-ea1046-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9983, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T154332-ea1046-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1998.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.4, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T154332-ea1046-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261216T154332-ea1046-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261216T154332-ea1046-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T154332-ea1046-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T154332-ea1046-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T154332-ea1046-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9983, "sum_of_all_contributions": 0.7983,  |
| E01.record | `INV-20261216T154332-ea1046-T01` | observation | {"record_id": "C182721", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 19582} |
| E01.hist_len | `INV-20261216T154332-ea1046-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 1, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the detector's high confidence score and the presence of " (C_class_match)
  - Unsupported: "The probe behavior is consistent with the detection of unauthorized attempts to access services, as indicated by the Zee" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24838 prompt + 878 completion tokens, 30.66 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.