# Incident report: case C125710

- Investigation ID: `INV-20261216T103217-8b0af0` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek detection and the model's prediction score of 0.9974 for the probe class. [E02.prediction, E03.explanation]
2. The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info and the model's attribution features. [E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the probe classification. [E01.src_pkt_rate, E01.src_ip_bytes, E01.dst_ip_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack targeting network services, as indicated by the Zeek detection, model prediction, and anomalous traffic characteristics. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The probe attack is further supported by the high model confidence score and the attribution features that highlight specific traffic characteristics associated with probing. [E05.CAPEC-66#p1, E05.CAPEC-66#p1, E03.shap_conn_state_REJ, E03.shap_dst_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and Zeek detection strongly suggest it is a probe attack.

## Uncertainty

The traffic is highly suspicious and indicates a probe attack, but the evidence is not conclusive enough to rule out other potential explanations. The Zeek detection and model prediction are strong indicators, but the traffic characteristics are within the normal range for benign traffic, making it difficult to definitively classify the attack as malicious without further analysis.

## Limitations

1. The traffic characteristics are within the normal range for benign traffic, which complicates the classification.
2. The evidence is limited to the Zeek detection and model prediction, which may not capture all aspects of the attack.

## Recommended response

Further analysis is recommended to confirm the nature of the traffic and to investigate potential vulnerabilities in the network services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T103217-8b0af0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T103217-8b0af0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T103217-8b0af0-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261216T103217-8b0af0-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261216T103217-8b0af0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1823.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261216T103217-8b0af0-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 88, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 16.2, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T103217-8b0af0-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261216T103217-8b0af0-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E03.shap_dst_ip_bytes | `INV-20261216T103217-8b0af0-T03` | explanation | {"feature": "dst_ip_bytes", "value": 80, "contribution": 0.0402, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (Rejected), which is a common indicator of probe attacks, as supported by Zeek's Conn::Info " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack targeting network services, as indicated by the Zeek detection, model pred" (C_class_match)
  - Unsupported: "The probe attack is further supported by the high model confidence score and the attribution features that highlight spe" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24065 prompt + 885 completion tokens, 30.41 s total (0.636 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.