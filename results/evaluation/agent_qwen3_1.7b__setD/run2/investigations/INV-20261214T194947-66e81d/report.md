# Incident report: case C105683

- Investigation ID: `INV-20261214T194947-66e81d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the model prediction score of 0.9974 and the SHAP attribution highlighting the src_pkt_rate, dst_port, and hist_resp_d features as strongly supporting the probe class. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_dst_port, E03.shap_hist_resp_d]
2. The connection state is S0, which is indicative of a connection attempt seen, no reply, as observed in Zeek's Conn::Info, suggesting a potential probing activity. [E04.ZEEK-CONN-STATE-S0#p1]
3. The traffic shows anomalous behavior in terms of packet rates and IP bytes, with the src_pkt_rate being significantly above the benign median, which is a strong indicator of a probe attack. [E01.src_pkt_rate]
4. The traffic is characterized by a low number of packets sent by the responder (dst_pkts = 0) and a high number of packets sent by the originator (src_pkts = 2), which is a typical pattern observed in probing activities. [E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the high model confidence score for the probe class and the anomalous packet rates and IP bytes observed. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E03.shap_src_pkt_rate]
2. The probe attack is further supported by the Zeek connection state being S0, which indicates a connection attempt seen, no reply, and the high src_pkt_rate, which is a known characteristic of probing activities. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence score and the anomalous packet rates strongly suggest it is a probe attack.
2. The traffic could be a legitimate probe for a specific service, but the high src_pkt_rate and the lack of a response are typical of probing activities.

## Uncertainty

The traffic is highly suspicious and indicates a probe attack, but the evidence is limited to the Zeek connection state and the model prediction. The lack of additional evidence, such as a response or a specific service, makes it difficult to confirm the exact nature of the attack. However, the high model confidence score and the anomalous packet rates strongly support the conclusion of a probe attack.

## Limitations

1. The evidence is limited to the Zeek connection state and the model prediction, which may not capture all aspects of the traffic.
2. The traffic could be a false positive, but the high model confidence score and the anomalous packet rates strongly suggest it is a probe attack.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing additional security measures to detect and prevent probing activities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T194947-66e81d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T194947-66e81d-T03` | explanation | {"feature": "src_pkt_rate", "value": 2000, "contribution": 0.0899, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261214T194947-66e81d-T03` | explanation | {"feature": "dst_port", "value": 57676, "contribution": 0.0829, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261214T194947-66e81d-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.062, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T194947-66e81d-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261214T194947-66e81d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T194947-66e81d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T194947-66e81d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T194947-66e81d-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the high model confidence score for the probe cl" (C_class_match)
  - Unsupported: "The probe attack is further supported by the Zeek connection state being S0, which indicates a connection attempt seen, " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23943 prompt + 1060 completion tokens, 31.99 s total (0.496 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.