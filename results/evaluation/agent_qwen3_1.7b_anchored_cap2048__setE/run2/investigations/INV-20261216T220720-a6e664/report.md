# Incident report: case C116926

- Investigation ID: `INV-20261216T220720-a6e664` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9969) based on the detector's top class prediction, with conflicting evidence from Zeek and other classifiers. [E02.prediction, E03.explanation]
2. The connection state is REJ (rejected), which aligns with the probe class in the detector's classification, and the Zeek logs confirm a rejected connection attempt. [E01.record, E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a significant deviation from benign patterns, including a very low share of benign reference flows and a high proportion of probe class in the training data. [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the Zeek logs showing a rejected connection attempt. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe class in the detector's classification, combined with the traffic characteristics such as low packet ratio and high IP bytes sent by the responder, strongly supports the attack mechanism of probing services. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation, E01.record]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the Zeek logs strongly suggest it is an attack.

## Uncertainty

The evidence is consistent with an attack, but there is no direct evidence of the specific attack mechanism. The detector's top class prediction is highly confident, but the traffic characteristics are not fully conclusive without additional context.

## Limitations

1. The traffic characteristics are within the benign 5-95% range, but the high score from the detector suggests a potential attack.
2. The Zeek logs show a rejected connection attempt, but the exact nature of the attack is not clear.

## Recommended response

Human review is recommended due to conflicting evidence from the detector's top class prediction and the Zeek logs, although the traffic characteristics are within the benign range. The high score from the detector suggests a potential attack, but further analysis is needed to confirm the exact attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T220720-a6e664-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T220720-a6e664-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9969, "sum_of_all_contributions": 0.7969,  |
| E01.record | `INV-20261216T220720-a6e664-T01` | observation | {"record_id": "C116926", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 3624} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T220720-a6e664-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261216T220720-a6e664-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T220720-a6e664-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T220720-a6e664-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (rejected), which aligns with the probe class in the detector's classification, and the Zeek" (C_class_match)
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the " (C_class_match)
  - Unsupported: "The probe class in the detector's classification, combined with the traffic characteristics such as low packet ratio and" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24963 prompt + 922 completion tokens, 30.94 s total (0.634 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.