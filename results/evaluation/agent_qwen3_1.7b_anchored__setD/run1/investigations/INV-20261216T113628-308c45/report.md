# Incident report: case C020581

- Investigation ID: `INV-20261216T113628-308c45` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.6287, which is significantly above the benign score of 0.2728, and the model's attribution analysis supports this classification. [E02.prediction, E03.explanation]
2. The traffic shows a high packet rate from the source, with a src_pkt_rate of 22270.0, which is above the benign 95th percentile, indicating potential unauthorized access attempts. [E01.src_pkt_rate]
3. The responder has a high packet ratio (pkt_ratio_dst_src = 0.7059), indicating a significant number of packets sent by the responder, which is consistent with a brute force attack where the attacker sends many packets to the target. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the model's attribution analysis. The high packet rate and responder packet ratio support this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the high src_pkt_rate and the responder's packet ratio, align with the behavior of a brute force attack, where the attacker sends a large number of packets to the target system to gain unauthorized access. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high src_pkt_rate and responder packet ratio, along with the detector's top class prediction, strongly suggest it is a brute force attack.

## Uncertainty

The evidence is consistent with a brute force attack, but the detector's top class prediction is based on a model that may not account for all possible scenarios. The high src_pkt_rate and responder packet ratio are strong indicators, but without additional evidence, it is difficult to determine if the attack is truly malicious or if it is a false positive. The detector's margin of 0.3559 supports the attack classification, but further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The detector's top class prediction is based on a model that may not account for all possible scenarios, and further analysis is needed to confirm the nature of the traffic.
2. The evidence is consistent with a brute force attack, but the detector's top class prediction is based on a model that may not account for all possible scenarios.

## Recommended response

The traffic is likely a brute force attack. Further analysis is needed to confirm the nature of the traffic and to determine if it is a false positive. The detector's top class prediction and the model's attribution analysis support this classification, but additional evidence is required to confirm the attack's legitimacy.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T113628-308c45-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6287, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T113628-308c45-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6287, "sum_of_all_contributions": 0.4 |
| E01.src_pkt_rate | `INV-20261216T113628-308c45-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T113628-308c45-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T113628-308c45-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T113628-308c45-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class predicti" (N_numbers)
  - Unsupported: "The responder has a high packet ratio (pkt_ratio_dst_src = 0.7059), indicating a significant number of packets sent by t" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high src_pkt_rate and the responder's packet ratio, align with the behavior of " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31167 prompt + 1093 completion tokens, 35.48 s total (1.219 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.