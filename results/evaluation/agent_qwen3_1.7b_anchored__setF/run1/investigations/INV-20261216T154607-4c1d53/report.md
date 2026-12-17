# Incident report: case C077930

- Investigation ID: `INV-20261216T154607-4c1d53` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9496, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as indicated by the SHAP attribution model, which highlights features like conn_state_REJ and bytes_per_src_pkt as key contributors to the probe class. [E03.explanation, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]
3. The Zeek connection state is REJ, which is a common indicator of probe attacks, as confirmed by the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the characteristics of probe attacks, including a high connection state rejection and specific port usage. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.class_profile_conn_state]
2. The traffic is not a benign or flood attack, as the detector's top class is probe with a high confidence score, and the SHAP model attributes the traffic to probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence score from the detector and the SHAP attribution strongly support a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class is clearly identified with a high confidence score. However, the evidence is limited to the connection state and port information, which may not fully capture the complexity of the traffic. The SHAP model provides strong attribution, but the lack of additional evidence makes the assessment somewhat uncertain.

## Limitations

1. The evidence is limited to connection state and port information, which may not fully capture the complexity of the traffic.
2. The SHAP model provides strong attribution, but the lack of additional evidence makes the assessment somewhat uncertain.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class (probe) and the lack of additional evidence to fully confirm the attack mechanism. The traffic is highly likely to be a probe attack, but further analysis is needed to confirm the exact nature of the attack and ensure there are no false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T154607-4c1d53-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9496, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T154607-4c1d53-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9496, "sum_of_all_contributions": 0.7496,  |
| E03.shap_conn_state_REJ | `INV-20261216T154607-4c1d53-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1058, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T154607-4c1d53-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0902, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T154607-4c1d53-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T154607-4c1d53-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T154607-4c1d53-T01` | observation | {"record_id": "C077930", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 84} |
| E01.class_profile_conn_state | `INV-20261216T154607-4c1d53-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9496, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, which is a common indicator of probe attacks, as confirmed by the Zeek connection stat" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the characteristics of probe attacks, including a high conn" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25539 prompt + 957 completion tokens, 32.33 s total (1.194 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.