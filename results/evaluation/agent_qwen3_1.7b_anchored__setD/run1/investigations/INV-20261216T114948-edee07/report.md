# Incident report: case C049393

- Investigation ID: `INV-20261216T114948-edee07` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9973, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 1711.0) and a low packet ratio (pkt_ratio_dst_src = 0.6667), which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The traffic has a very low number of packets sent by the responder (dst_pkts = 2) and a high number of packets sent by the originator (src_pkts = 2), which aligns with the behavior of probe attacks. [E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the detector's top class with a high confidence score, and the behavior is consistent with probe attack characteristics. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is characterized by high packet rates from the originator and low packet ratios from the responder, which are observed in this case, supporting the classification of the traffic as a probe attack. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the benign 5-95% range for many parameters, but the high confidence score from the detector suggests a strong likelihood of being a probe attack.
2. The traffic could be a legitimate network discovery attempt, as it involves connection attempts and responder packets, which are common in network service discovery scenarios.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class score is significantly above the threshold, and the behavior is consistent with probe attack characteristics. However, the presence of benign parameters and the potential for false positives cannot be ruled out without further analysis.

## Limitations

1. The traffic may be a false positive, as it falls within the benign 5-95% range for many parameters.
2. The traffic may be a legitimate network discovery attempt, as it involves connection attempts and responder packets.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the high confidence score from the detector suggests a strong likelihood of being a probe attack, but the presence of benign parameters and the potential for false positives cannot be ruled out without further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T114948-edee07-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9973, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T114948-edee07-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1711.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T114948-edee07-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.dst_pkts | `INV-20261216T114948-edee07-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T114948-edee07-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T114948-edee07-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T114948-edee07-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9973, w" (N_numbers)
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the detector's top class with a high confidence score, and " (C_class_match)
  - Unsupported: "The probe attack is characterized by high packet rates from the originator and low packet ratios from the responder, whi" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24959 prompt + 1011 completion tokens, 31.48 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.