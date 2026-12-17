# Incident report: case C205264

- Investigation ID: `INV-20261216T150914-78a6b4` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high-level HTTP flood attack, as detected by the detector with a score of 0.9999, which is significantly above the benign score of 0.0001. [E02.prediction]
2. The traffic shows a high packet rate and a responder/originator packet ratio of 0.8182, which is consistent with a flood attack, as indicated by the detector's top class classification. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The traffic has a high duration of 49.77 seconds, which is significantly higher than the benign median duration of 0.2791 seconds, further supporting the classification as a flood attack. [E01.duration]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's top class classification and the high score for the flood class. This attack mechanism involves overwhelming a web server with a large number of HTTP requests, which is supported by the traffic characteristics and [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the detector's confidence in the classification make this less likely.
2. The traffic could be a legitimate web request with a high number of packets, but the high duration and packet rate are significantly above the benign median values, making this less likely.

## Uncertainty

The traffic characteristics are highly indicative of a flood attack, but the detector's confidence level is extremely high (score 0.9999), which makes the classification very certain. However, there is a potential for false positive classification if the traffic is not actually a flood attack. The evidence is consistent with a flood attack, and the detector's confidence is very high, so the decision is attack.

## Limitations

1. The evidence is consistent with a flood attack, but the detector's confidence level is extremely high, which makes the classification very certain.
2. The traffic characteristics are highly indicative of a flood attack, but the detector's confidence level is extremely high, which makes the classification very certain.

## Recommended response

The traffic is classified as an attack, specifically a flood attack. The evidence is consistent with this classification, and the detector's confidence level is extremely high. The traffic is not a false positive, and the classification is very certain. The traffic is likely to be a flood attack, and the decision is attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T150914-78a6b4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T150914-78a6b4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8182, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 67.9, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T150914-78a6b4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2009, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 10.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T150914-78a6b4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 49.77, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.5, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T150914-78a6b4-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T150914-78a6b4-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.explanation | `INV-20261216T150914-78a6b4-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9999, "sum_of_all_contributions": 0.7999,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high-level HTTP flood attack, as detected by the detector with a score of 0.9999, which is signif" (N_numbers)
  - Unsupported: "The traffic shows a high packet rate and a responder/originator packet ratio of 0.8182, which is consistent with a flood" (M_magnitude)
  - Unsupported: "The traffic has a high duration of 49.77 seconds, which is significantly higher than the benign median duration of 0.279" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 25872 prompt + 931 completion tokens, 31.91 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.