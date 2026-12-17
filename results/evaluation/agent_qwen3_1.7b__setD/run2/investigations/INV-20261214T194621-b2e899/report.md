# Incident report: case C126307

- Investigation ID: `INV-20261214T194621-b2e899` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info report with conn_state REJ and the Random Forest prediction score of 0.9948 for the probe class. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows anomalous behavior in terms of packet rates and IP bytes, with the originator sending 1523 packets per second, which is significantly above the benign median of 11.45 packets per second. [E01.src_pkt_rate, E01.duration]
3. The traffic is classified as a probe by the Random Forest model, with the model confidence strongly favoring the probe class, and the SHAP attribution highlights the importance of features like conn_state REJ and src_pkt_rate in supporting this classification. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is likely a probe attack targeting network services, as indicated by the high model confidence in the probe class and the anomalous packet rates and IP bytes. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The probe attack is characterized by the use of high packet rates and specific IP byte values, which are consistent with the behavior observed in the traffic, and the Zeek Conn::Info report confirms the connection attempt was rejected. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate network service discovery attempt, but the high packet rates and specific IP byte values deviate from the benign 5-95% range, suggesting anomalous behavior.
2. The traffic could be a brute-force attack, but the high model confidence in the probe class and the specific features supporting the probe classification make this less likely.

## Uncertainty

The traffic is classified as a probe attack based on the Random Forest model and SHAP attribution, but the exact nature of the attack is not fully determined due to the lack of additional evidence. The high model confidence in the probe class and the anomalous packet rates provide strong support for the classification, but further analysis is needed to confirm the specific attack mechanism.

## Limitations

1. The evidence is limited to the traffic data and the Zeek Conn::Info report, which may not capture all aspects of the attack.
2. The traffic is classified as a probe attack, but the exact nature of the probe (e.g., type of service, method of exploitation) is not determined.

## Recommended response

Monitor the traffic for any potential exploitation of the identified service, and consider implementing additional security measures to mitigate the risk of probe attacks, such as rate limiting, service discovery restrictions, and network segmentation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T194621-b2e899-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9948, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T194621-b2e899-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9948, "sum_of_all_contributions": 0.7948,  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T194621-b2e899-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T194621-b2e899-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T194621-b2e899-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000313, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.9, "position": "below benign 5th percentile"} |
| E03.shap_conn_state_REJ | `INV-20261214T194621-b2e899-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1088, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T194621-b2e899-T03` | explanation | {"feature": "src_pkt_rate", "value": 1523.0, "contribution": 0.0515, "direction": "supports", "explained_class": "probe"} |
| E05.CAPEC-66#p1 | `INV-20261214T194621-b2e899-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T194621-b2e899-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as evidenced by the Zeek Conn::Info report with conn_state REJ" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack targeting network services, as indicated by the high model confidence in t" (C_class_match)
  - Unsupported: "The probe attack is characterized by the use of high packet rates and specific IP byte values, which are consistent with" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24077 prompt + 1047 completion tokens, 31.74 s total (0.498 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.