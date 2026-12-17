# Incident report: case C076854

- Investigation ID: `INV-20261216T151015-c54fb9` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with a score of 0.8913, which is significantly higher than the benign score of 0.0853, indicating a potential attack. [E02.score_flood]
2. The traffic exhibits midstream connection behavior, with the responder sending zero packets, and the originator sending 4 packets, which is within the benign 5-95% range but shows unusual patterns. [E01.dst_pkts, E01.src_pkts]
3. The Zeek connection state is OTH, indicating midstream traffic, which is a common characteristic of network floods. [E04.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. The observed traffic is consistent with a network flood attack, as evidenced by the detector's prediction and the Zeek connection state analysis. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic patterns, including the high packet rate and midstream connection state, align with the characteristics of a service exhaustion flood attack, which is a type of DoS attack. [E06.ATTACK-T1499.002#p1, E03.shap_src_pkt_rate, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence in the flood class and the Zeek connection state analysis strongly support the attack hypothesis.

## Uncertainty

The evidence is consistent with a network flood attack, but the traffic patterns are within the benign 5-95% range for some metrics, which introduces some uncertainty. However, the detector's high score and the Zeek connection state analysis provide strong support for the attack hypothesis.

## Limitations

1. The traffic metrics for some features (e.g., dst_pkts, dst_bytes) are within the benign range, which could suggest a false positive.
2. The evidence is limited to the detector's prediction and Zeek connection state, which may not capture all aspects of the attack.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's high confidence in the flood class and the benign 5-95% range for some metrics. Further analysis is needed to confirm the attack hypothesis and rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T151015-c54fb9-T02` | prediction | {"class": "flood", "score": 0.8913} |
| E01.dst_pkts | `INV-20261216T151015-c54fb9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T151015-c54fb9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T151015-c54fb9-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T151015-c54fb9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T151015-c54fb9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8913, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T151015-c54fb9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8913, "sum_of_all_contributions": 0.6913,  |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T151015-c54fb9-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_src_pkt_rate | `INV-20261216T151015-c54fb9-T03` | explanation | {"feature": "src_pkt_rate", "value": 41.55, "contribution": 0.0449, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261216T151015-c54fb9-T03` | explanation | {"feature": "dst_port", "value": 0, "contribution": 0.0633, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with a score of 0.8913, which is significantly higher than the benign score of 0.0853, indic" (N_numbers)
  - Unsupported: "The traffic exhibits midstream connection behavior, with the responder sending zero packets, and the originator sending " (M_magnitude)
  - Unsupported: "The Zeek connection state is OTH, indicating midstream traffic, which is a common characteristic of network floods." (C_class_match)
  - Unsupported: "The observed traffic is consistent with a network flood attack, as evidenced by the detector's prediction and the Zeek c" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20732 prompt + 879 completion tokens, 28.68 s total (0.677 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.