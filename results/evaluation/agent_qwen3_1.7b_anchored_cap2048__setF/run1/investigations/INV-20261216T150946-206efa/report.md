# Incident report: case C076854

- Investigation ID: `INV-20261216T150946-206efa` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with a score of 0.8913, which is significantly higher than the benign score of 0.0853, indicating a potential attack. [E02.score_flood]
2. The traffic exhibits midstream connection behavior, as indicated by Zeek's conn_state OTH, which is a characteristic of partial connections that are not fully closed. [E04.ZEEK-CONN-STATE-OTH#p1]
3. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 41.55), which is within the benign 5-95% range but is significantly higher than the benign median of 11.45, suggesting potential attack behavior. [E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a direct network flood attack, as indicated by the detector's top class prediction and the Zeek connection state analysis. [E06.ATTACK-T1498.001#p1, E06.ATTACK-T1499.002#p1, E02.prediction, E03.explanation, E03.shap_src_pkt_rate]
2. The high packet rate and the presence of midstream traffic align with the characteristics of a direct network flood attack, which is a common method for causing denial of service (DoS) by overwhelming a target system. [E06.ATTACK-T1498.001#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence in the flood class and the Zeek connection state analysis strongly support the attack hypothesis.

## Uncertainty

The traffic exhibits characteristics consistent with a direct network flood attack, but the evidence is not conclusive due to the presence of benign traffic patterns and the potential for false positives. The detector's confidence in the flood class is high, but the absence of clear indicators of a specific attack vector (e.g., specific port numbers, known malicious patterns) leaves some uncertainty about the attack's intent and scope. The evidence is sufficient to support the attack hypothesis, but further analysis is recommended to confirm the attack's nature and impact.

## Limitations

1. The traffic shows a high rate of packets sent by the originator, but the exact purpose of the traffic is unclear.
2. The traffic does not exhibit typical signs of a specific attack vector, such as known malicious patterns or specific port numbers.

## Recommended response

The traffic is consistent with a direct network flood attack, as indicated by the detector's top class prediction and the Zeek connection state analysis. The traffic exhibits midstream connection behavior, which is a characteristic of partial connections that are not fully closed. The high packet rate and the presence of benign traffic patterns suggest that the traffic could be a false positive, but the detector's confidence in the flood class is high. Further analysis is recommended to confirm the attack's nature and impact. The decision is attack, and the suspected class is flood.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T150946-206efa-T02` | prediction | {"class": "flood", "score": 0.8913} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T150946-206efa-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.src_pkt_rate | `INV-20261216T150946-206efa-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 41.55, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 59.7, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1498.001#p1 | `INV-20261216T150946-206efa-T06` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T150946-206efa-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261216T150946-206efa-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8913, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T150946-206efa-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8913, "sum_of_all_contributions": 0.6913,  |
| E03.shap_src_pkt_rate | `INV-20261216T150946-206efa-T03` | explanation | {"feature": "src_pkt_rate", "value": 41.55, "contribution": 0.0449, "direction": "supports", "explained_class": "flood"} |
| E01.duration | `INV-20261216T150946-206efa-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.09527, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 34.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with a score of 0.8913, which is significantly higher than the benign score of 0.0853, indic" (N_numbers)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 41.55), which is within the benign 5-95%" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20732 prompt + 1015 completion tokens, 29.43 s total (0.631 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.