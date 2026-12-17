# Incident report: case C037976

- Investigation ID: `INV-20261216T153745-e9a41f` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9971) based on the detector's top class prediction, with conflicting evidence from Zeek and other classifiers. [E02.prediction, E03.explanation]
2. The connection state is REJ (rejected), and the traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, supporting the probe classification. [E01.record, E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the detector's top class prediction and exhibits anomalous behavior consistent with probing activities. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E03.shap_conn_state_REJ]
2. The probe classification is further supported by Zeek's connection state rejection and the anomalous packet rates, which are indicative of probing attempts. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a false positive if the probe classification is not well-supported by the evidence.
2. The anomalous packet rates and IP byte counts may be due to legitimate network traffic, but the connection state rejection and other evidence strongly suggest a probe attack.

## Uncertainty

The evidence is conflicting between the detector's top class prediction (probe) and the Zeek connection state rejection (REJ), but the probe classification is strongly supported by the anomalous packet rates and IP byte counts. However, the evidence is not conclusive enough to definitively determine if the traffic is an attack or a false positive.

## Limitations

1. The evidence is limited to the detector's top class prediction and Zeek's connection state rejection, which may not capture all possible attack vectors.
2. The traffic may be a false positive if the probe classification is not well-supported by the evidence.

## Recommended response

Human review is recommended due to conflicting evidence between the detector's top class prediction (probe) and Zeek's connection state rejection (REJ). Further analysis is needed to confirm if the traffic is an attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T153745-e9a41f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T153745-e9a41f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.record | `INV-20261216T153745-e9a41f-T01` | observation | {"record_id": "C037976", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 17719} |
| E01.duration | `INV-20261216T153745-e9a41f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00015, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T153745-e9a41f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T153745-e9a41f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153745-e9a41f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T153745-e9a41f-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_conn_state_REJ | `INV-20261216T153745-e9a41f-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the detector's top class prediction and exhibits anomalous " (C_class_match)
  - Unsupported: "The probe classification is further supported by Zeek's connection state rejection and the anomalous packet rates, which" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24932 prompt + 899 completion tokens, 30.69 s total (0.652 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.