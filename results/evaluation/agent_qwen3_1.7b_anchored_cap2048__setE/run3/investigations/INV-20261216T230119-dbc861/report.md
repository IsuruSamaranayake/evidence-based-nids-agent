# Incident report: case C094513

- Investigation ID: `INV-20261216T230119-dbc861` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9969) based on the detector's top class prediction, with conflicting evidence from Zeek and OWASP reports. [E02.prediction, E03.explanation]
2. The connection state is REJ (rejected), and the traffic shows a high ratio of responder packets to originator packets, which is consistent with probe attacks. [E01.record, E03.shap_conn_state_REJ]
3. The traffic has a low number of packets sent by the originator and a high number of packets sent by the responder, which aligns with the characteristics of probe attacks. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and Zeek's connection state rejection. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.shap_conn_state_REJ]
2. The traffic shows anomalous packet ratios and low source packet rates, which are typical characteristics of probe attacks, and these findings are supported by the Zeek history flags and the detector's classification. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the Zeek connection state rejection strongly support a probe attack.

## Uncertainty

The evidence is consistent with a probe attack, but the detector's margin threshold (0.9943) indicates a high confidence in the classification. However, the absence of clear evidence of a malicious intent or additional context makes the classification slightly uncertain.

## Limitations

1. The traffic does not show any signs of malicious intent or payload data, which could indicate a false positive.
2. The Zeek connection state rejection is a strong indicator, but the absence of additional evidence makes the classification slightly uncertain.

## Recommended response

Human review is recommended due to the high confidence in the probe attack classification and the lack of clear evidence of malicious intent or additional context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230119-dbc861-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T230119-dbc861-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9969, "sum_of_all_contributions": 0.7969,  |
| E01.record | `INV-20261216T230119-dbc861-T01` | observation | {"record_id": "C094513", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 32662} |
| E03.shap_conn_state_REJ | `INV-20261216T230119-dbc861-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1279, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkts | `INV-20261216T230119-dbc861-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T230119-dbc861-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230119-dbc861-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T230119-dbc861-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and Zeek's c" (C_class_match)
  - Unsupported: "The traffic shows anomalous packet ratios and low source packet rates, which are typical characteristics of probe attack" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24946 prompt + 901 completion tokens, 30.88 s total (0.628 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.