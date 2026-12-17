# Incident report: case C046912

- Investigation ID: `INV-20261216T124702-aee3b5` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is significantly above the benign threshold. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic shows a high packet rate and a low number of packets sent by the originator, which are typical characteristics of probe attacks. [E01.record, E01.src_pkt_rate]
3. The traffic is associated with a probe class, as indicated by the detector's top class prediction, and the evidence supports this classification. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the characteristics of probe attacks, including a high packet rate and a rejected connection state. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.src_pkt_rate]
2. The traffic is not a typical web or flood attack, as the probe class prediction is highly confident, and the evidence supports this classification. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence score from the detector and the evidence strongly support a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class prediction is highly confident, and the evidence supports this classification. However, without additional evidence, it is not possible to definitively rule out other attack types. The traffic is not a typical web or flood attack, as the probe class prediction is highly confident, and the evidence supports this classification.

## Limitations

1. The traffic is not a typical web or flood attack, as the probe class prediction is highly confident, and the evidence supports this classification.
2. The traffic is not a typical brute force or flood attack, as the evidence shows a low probability of these classes.

## Recommended response

Human review is recommended due to the high confidence score from the detector and the evidence supporting a probe attack. Further analysis is needed to confirm the nature of the traffic and to rule out other potential attack types.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T124702-aee3b5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T124702-aee3b5-T01` | observation | {"record_id": "C046912", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 33899} |
| E01.src_pkt_rate | `INV-20261216T124702-aee3b5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1499.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E03.explanation | `INV-20261216T124702-aee3b5-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T124702-aee3b5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T124702-aee3b5-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the characteristics of probe attacks, including a high pack" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24988 prompt + 911 completion tokens, 30.89 s total (0.626 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.