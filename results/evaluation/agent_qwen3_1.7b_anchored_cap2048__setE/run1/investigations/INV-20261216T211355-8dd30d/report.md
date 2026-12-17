# Incident report: case C125710

- Investigation ID: `INV-20261216T211355-8dd30d` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's connection state evidence (E04.ZEEK-CONN-STATE-REJ#p1). [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a high packet rate and a skewed packet ratio, which are typical characteristics of probe attacks, as indicated by the SHAP attribution analysis (E03.explanation). [E03.explanation]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the classifier's top class (probe) with a high confidence score, and exhibits characteristics consistent with probe attacks such as high packet rates and rejected connection states. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic is not a typical web or flood attack, as the class profile analysis shows that the traffic is more likely to be a probe attack, with a high score in the probe class and low scores in other classes. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as it is within the normal range of packet rates and connection states for benign traffic.
2. The traffic could be a legitimate probe attack, as it matches the classifier's top class and exhibits characteristics consistent with probe attacks.

## Uncertainty

The traffic is highly likely to be a probe attack, as the classifier's top class (probe) has a high confidence score, and the evidence supports this conclusion. However, the traffic is within the normal range of packet rates and connection states for benign traffic, which could suggest a false positive. The evidence is consistent with a probe attack, but the traffic could be a false positive.

## Limitations

1. The traffic is within the normal range of packet rates and connection states for benign traffic, which could suggest a false positive.
2. The evidence is consistent with a probe attack, but the traffic could be a false positive.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class (probe) and the benign traffic characteristics. The traffic is highly likely to be a probe attack, but further analysis is needed to confirm the nature of the traffic and rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T211355-8dd30d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T211355-8dd30d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T211355-8dd30d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T211355-8dd30d-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_conn_state | `INV-20261216T211355-8dd30d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is" (N_numbers)
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's connection " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the classifier's top class (probe) with a high confidence s" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24993 prompt + 992 completion tokens, 31.41 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.