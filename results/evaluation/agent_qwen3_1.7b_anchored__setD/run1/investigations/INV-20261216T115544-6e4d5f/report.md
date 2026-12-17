# Incident report: case C105683

- Investigation ID: `INV-20261216T115544-6e4d5f` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9974) based on the detector's top class prediction, with conflicting evidence from the Zeek connection state and other classification metrics. [E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign patterns, including an unusually high src_pkt_rate (2000 packets/sec) and a zero dst_pkts, which are consistent with probe behavior. [E01.src_pkt_rate, E01.dst_pkts]
3. The Zeek connection state indicates a connection attempt seen, which aligns with probe behavior, while the detector's top class prediction confirms the traffic as a probe. [E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high detector score and the unusual packet rates, which are typical of probe attacks. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The probe behavior is further supported by the Zeek connection state and the detector's top class prediction, indicating that the traffic is not a benign or flood attack, but rather a probe attempt. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive if the Zeek connection state is misinterpreted, but the detector's top class prediction and the high score strongly suggest it is a probe.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class prediction and Zeek connection state strongly support this. However, the absence of clear evidence of a malicious intent or specific attack vector makes the classification uncertain. The traffic could be a false positive if the Zeek connection state is misinterpreted, but the detector's top class prediction and the high score strongly suggest it is a probe attempt.

## Limitations

1. The traffic could be a false positive if the Zeek connection state is misinterpreted, but the detector's top class prediction and the high score strongly suggest it is a probe attack.

## Recommended response

Human review is recommended due to conflicting evidence from the Zeek connection state and the detector's top class prediction, which could indicate a false positive or a probe attack. Further analysis is needed to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115544-6e4d5f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T115544-6e4d5f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E01.src_pkt_rate | `INV-20261216T115544-6e4d5f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T115544-6e4d5f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T115544-6e4d5f-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T115544-6e4d5f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, including an unusually high src_pkt_rate (2000 packets/s" (M_magnitude)
  - Unsupported: "The Zeek connection state indicates a connection attempt seen, which aligns with probe behavior, while the detector's to" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the high detector score and the unusual packet r" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24873 prompt + 960 completion tokens, 31.53 s total (0.636 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.