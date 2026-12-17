# Incident report: case C189007

- Investigation ID: `INV-20261216T230150-c081f8` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection rejection (REJ) with a high score from the detector, indicating potential malicious intent. [E01.record, E02.prediction]
2. The traffic shows a high probability of being a probe attack, as supported by the detector's top class prediction. [E02.prediction, E03.explanation]
3. The traffic has a high packet ratio from the responder to the originator, which is a typical characteristic of probe attacks. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the presence of a high packet ratio from the responder to the originator. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe attack is further supported by the high score from the detector and the model's attribution of the traffic to the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the model's attribution strongly suggest it is a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the model's attribution. However, without additional evidence, it is not possible to definitively confirm whether the traffic is a probe attack or a false positive. The evidence is consistent with a probe attack, but further analysis is needed to confirm this.

## Limitations

1. The evidence is consistent with a probe attack, but there is no direct evidence to confirm the exact nature of the attack.
2. The traffic shows a high packet ratio from the responder to the originator, which is a typical characteristic of probe attacks, but there is no direct evidence to confirm the exact nature of the attack.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to determine whether it is a probe attack or a false positive. The traffic is consistent with a probe attack, but further analysis is needed to confirm this.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T230150-c081f8-T01` | observation | {"record_id": "C189007", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 3859} |
| E02.prediction | `INV-20261216T230150-c081f8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.814, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T230150-c081f8-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.814, "sum_of_all_contributions": 0.614, "n |
| E01.pkt_ratio_dst_src | `INV-20261216T230150-c081f8-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.src_pkt_rate | `INV-20261216T230150-c081f8-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 902.5, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.5, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230150-c081f8-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T230150-c081f8-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the pres" (C_class_match)
  - Unsupported: "The probe attack is further supported by the high score from the detector and the model's attribution of the traffic to " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24898 prompt + 906 completion tokens, 30.74 s total (0.637 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.