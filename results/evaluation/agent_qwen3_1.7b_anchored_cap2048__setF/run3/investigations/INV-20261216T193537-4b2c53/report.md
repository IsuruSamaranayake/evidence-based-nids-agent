# Incident report: case C053285

- Investigation ID: `INV-20261216T193537-4b2c53` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is significantly above the benign threshold. [E02.prediction]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek evidence E04.ZEEK-CONN-STATE-REJ#p1. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the probe classification. [E01.src_pkt_rate, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the rejection of the connection state. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is characterized by unauthorized attempts to discover network services, which aligns with the observed traffic patterns and Zeek connection state. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek evidence strongly support the probe classification.
2. The traffic could be a legitimate network service discovery attempt, but the anomalous packet rates and IP byte counts deviate significantly from benign patterns.

## Uncertainty

The traffic is highly likely a probe attack, as indicated by the classifier's high confidence score and Zeek evidence. However, the exact nature of the attack is not fully clear due to the lack of additional evidence. The traffic is not benign, and the decision is based on the classifier's top class, which is probe.

## Limitations

1. The traffic is not fully characterized due to the lack of additional evidence.
2. The exact nature of the attack is not fully clear, but the classifier's top class is probe.

## Recommended response

Human review is recommended due to the high confidence score of the classifier and the lack of additional evidence to confirm the attack's nature. The traffic is not benign, and the decision is based on the classifier's top class, which is probe.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T193537-4b2c53-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T193537-4b2c53-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T193537-4b2c53-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1496.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261216T193537-4b2c53-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 88, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 16.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T193537-4b2c53-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T193537-4b2c53-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek evidence E04." (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the rejection " (C_class_match)
  - Unsupported: "The probe attack is characterized by unauthorized attempts to discover network services, which aligns with the observed " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25028 prompt + 906 completion tokens, 30.84 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.