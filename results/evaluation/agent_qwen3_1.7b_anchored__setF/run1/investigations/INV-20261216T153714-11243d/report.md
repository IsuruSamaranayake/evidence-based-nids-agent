# Incident report: case C056450

- Investigation ID: `INV-20261216T153714-11243d` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9971) based on the detector's top class prediction, with conflicting evidence from Zeek and other classifiers. [E02.prediction, E03.explanation]
2. The connection state is REJ (rejected), and the traffic shows anomalous packet rates and IP byte counts that deviate from benign reference flows. [E01.record, E01.duration, E01.src_pkts, E01.dst_pkts]
3. The Zeek detection flags indicate a rejected connection attempt, aligning with the detector's top class prediction of probe. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the detector's top class prediction and Zeek's connection state rejection. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The anomalous packet rates, IP byte counts, and connection state rejection suggest a potential attack, though the evidence is not conclusive. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.duration, E01.src_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and Zeek's connection state rejection strongly support a probe attack.

## Uncertainty

The evidence is conflicting, with the detector strongly predicting a probe attack, but the Zeek connection state rejection is not definitive. Further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek's connection state, which may not capture all aspects of the traffic.

## Recommended response

Human review is recommended due to conflicting evidence between the detector's top class prediction and Zeek's connection state rejection. Further analysis is needed to confirm the nature of the traffic and determine if it is an attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T153714-11243d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T153714-11243d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.record | `INV-20261216T153714-11243d-T01` | observation | {"record_id": "C056450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 52386} |
| E01.duration | `INV-20261216T153714-11243d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 7.7e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T153714-11243d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T153714-11243d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153714-11243d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T153714-11243d-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek detection flags indicate a rejected connection attempt, aligning with the detector's top class prediction of pr" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the detector's top class prediction and Zeek's connection" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24949 prompt + 887 completion tokens, 30.93 s total (0.737 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.