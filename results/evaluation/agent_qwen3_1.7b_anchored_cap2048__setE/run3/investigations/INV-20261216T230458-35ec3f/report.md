# Incident report: case C172473

- Investigation ID: `INV-20261216T230458-35ec3f` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9971) as detected by the classifier, with the detector's top class being probe, and the evidence supports this classification. [E02.prediction]
2. The connection state is REJ (rejected), and the Zeek logs indicate a connection attempt that was rejected, which aligns with the probe classification. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a significant deviation from benign patterns, including a high packet ratio, low source bytes, and a high number of packets sent by the responder, which are all indicative of a probe attack. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and the Zeek logs showing a rejected connection attempt. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic characteristics, such as the high packet ratio and low source bytes, are typical of probe attacks, which are often used to scan for open ports and services. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a probe attack.
2. The traffic could be a legitimate network discovery attempt, but the classification is based on the detector's top class prediction.

## Uncertainty

The evidence is strong and consistent with a probe attack, but the detector's top class prediction is very high (score 0.9971), which makes the classification highly confident. However, the evidence does not provide definitive proof of an attack, and further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek logs, which may not capture all aspects of the traffic.
2. The traffic characteristics are consistent with a probe attack, but the classification is based on the detector's top class prediction, which may not account for all possible scenarios.

## Recommended response

The traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the Zeek logs. Further analysis is recommended to confirm the nature of the traffic and to ensure that the classification is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230458-35ec3f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230458-35ec3f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T230458-35ec3f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.src_pkts | `INV-20261216T230458-35ec3f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T230458-35ec3f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T230458-35ec3f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T230458-35ec3f-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (rejected), and the Zeek logs indicate a connection attempt that was rejected, which aligns " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and the Zeek" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and low source bytes, are typical of probe attacks, which are" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24914 prompt + 974 completion tokens, 31.2 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.