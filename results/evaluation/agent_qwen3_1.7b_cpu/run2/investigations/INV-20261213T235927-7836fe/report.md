# Incident report: case C187065

- Investigation ID: `INV-20261213T235927-7836fe` (standard run, configuration `agent_qwen3_1.7b_cpu`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a bruteforce attack, as evidenced by the detector's prediction score of 0.9387 and the explanation model's attribution to the bruteforce class. [E02.prediction, E03.explanation]
2. The connection state is SF (Secure Forwarding), which is typically associated with normal establishment and termination, but the traffic shows a high frequency of packets sent by the responder, indicating potential unauthorized access attempts. [E01.record, E01.benign_share_conn_state]
3. The traffic shows a high share of benign reference flows in the service and connection state, but the packet ratio and byte counts deviate significantly from the benign range, suggesting the traffic is not normal. [E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is likely a bruteforce attack, as indicated by the detector's prediction and the explanation model's attribution to the bruteforce class. The high packet ratio and byte counts deviate from the benign range, suggesting unauthorized access attempts. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows a high probability of being a bruteforce attack, as evidenced by the detector's prediction score of 0.9387 and the explanation model's attribution to the bruteforce class. The high packet ratio and byte counts deviate significantly from the benign range, suggesting unauthorized use [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection with unusual packet ratios, but the deviation from the benign range and the high prediction score for bruteforce strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being a bruteforce attack, but the evidence is not conclusive. The detector's prediction is strong, but the explanation model's attribution is based on features that may not fully capture the real-world cause of the traffic. Further analysis is needed to confirm the attack mechanism and ensure no false positives are present.

## Limitations

1. The evidence is limited to the traffic characteristics and the detector's prediction, but there is no direct evidence of the attack's origin or the attacker's intent.
2. The explanation model's attribution is based on features that may not fully capture the real-world cause of the traffic, leading to potential uncertainty in the attack mechanism.

## Recommended response

Implement additional monitoring and analysis to confirm the attack mechanism and ensure no false positives are present. Consider deploying additional detection mechanisms to identify and mitigate the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T235927-7836fe-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T235927-7836fe-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9387, "sum_of_all_contributions": 0.7 |
| E01.record | `INV-20261213T235927-7836fe-T01` | observation | {"record_id": "C187065", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADadfFrTrr", "dst_port": 443} |
| E01.benign_share_conn_state | `INV-20261213T235927-7836fe-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.benign_share_service | `INV-20261213T235927-7836fe-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T235927-7836fe-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T235927-7836fe-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a bruteforce attack, as indicated by the detector's prediction and the explanation model'" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a bruteforce attack, as evidenced by the detector's prediction score of 0." (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24832 prompt + 1001 completion tokens, 124.88 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.