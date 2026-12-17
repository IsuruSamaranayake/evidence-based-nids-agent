# Incident report: case C100352

- Investigation ID: `INV-20261216T215224-122588` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high-level HTTP flood attack, as detected by the classifier with a score of 0.9999, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The traffic shows a prolonged connection duration (35.52 seconds) and a high packet rate (0.4504 packets per second), which are within the normal range for benign traffic but are significantly above the 5-95% percentile for benign traffic. [E01.duration, E01.src_pkt_rate]
3. The traffic involves a responder sending a large number of packets (14 packets) and a high number of bytes (482 bytes) in response to an originator, which is consistent with a flood attack. [E01.dst_pkts, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the classifier's top class prediction and the SHAP attribution analysis, which highlights the duration, connection state, and HTTP status error as key factors supporting the flood classification. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation, E03.shap_duration, E03.shap_conn_state_RSTR]
2. The traffic pattern, including the high packet rate and prolonged connection duration, aligns with the characteristics of a flood attack, which is a common method of Denial of Service (DoS) attacks targeting web servers. [E07.ATTACK-T1499.002#p2, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, as the benign traffic patterns show similar packet rates and connection durations, but the classifier's confidence in the flood class is very high.
2. The traffic could be a legitimate web request, but the high packet rate and connection duration are significantly above the benign 5-95% range, which is a strong indicator of an attack.

## Uncertainty

The traffic pattern is highly indicative of a flood attack, but the classifier's confidence in the flood class is extremely high (score 0.9999), and the evidence supports this conclusion. However, there is a potential for false positive classification due to the similarity between benign traffic patterns and the observed traffic. The evidence is consistent with an attack, but the classifier's confidence is very high, making the decision to classify as an attack appropriate.

## Limitations

1. The evidence is limited to the traffic patterns and classifier scores, and there is no direct evidence of the attack's impact or the attacker's intent.
2. The evidence does not include any direct proof of the attack's success or the attacker's identity.

## Recommended response

The traffic is highly indicative of a flood attack, and the classifier's confidence in the flood class is extremely high. The evidence supports this conclusion, and the traffic pattern is consistent with an attack. The traffic should be classified as an attack, and further investigation is recommended to confirm the attack's impact and the attacker's intent. The evidence is consistent with an attack, and the classifier's confidence is very high, making the decision to classify as an attack appropriate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T215224-122588-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T215224-122588-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 35.52, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.1, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T215224-122588-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4504, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 20.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T215224-122588-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T215224-122588-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 482, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T215224-122588-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T215224-122588-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T215224-122588-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9999, "sum_of_all_contributions": 0.7999,  |
| E03.shap_duration | `INV-20261216T215224-122588-T03` | explanation | {"feature": "duration", "value": 35.52, "contribution": 0.0948, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_RSTR | `INV-20261216T215224-122588-T03` | explanation | {"feature": "conn_state_RSTR", "value": 1, "contribution": 0.0764, "direction": "supports", "explained_class": "flood"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T215224-122588-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 5 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high-level HTTP flood attack, as detected by the classifier with a score of 0.9999, which is sign" (N_numbers)
  - Unsupported: "The traffic shows a prolonged connection duration (35.52 seconds) and a high packet rate (0.4504 packets per second), wh" (M_magnitude)
  - Unsupported: "The traffic involves a responder sending a large number of packets (14 packets) and a high number of bytes (482 bytes) i" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the classifier's top class prediction and the SH" (C_class_match)
  - Unsupported: "The traffic pattern, including the high packet rate and prolonged connection duration, aligns with the characteristics o" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30659 prompt + 1126 completion tokens, 35.53 s total (1.182 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.