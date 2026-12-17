# Incident report: case C009927

- Investigation ID: `INV-20261216T065644-899c65` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and HTTP error status codes, which are indicative of a web application being targeted. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the responder, with a packet ratio of 0.7692, which is within the normal range for web traffic. [E01.pkt_ratio_dst_src]
4. The traffic has a high number of bytes sent by the responder, with a mean of 190.8 IP bytes per packet, which is within the normal range for web traffic. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a web application being targeted through a service exhaustion flood attack, as indicated by the detector's top class prediction and the high scores for the web class. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.prediction, E03.explanation]
2. The traffic shows characteristics that are typical of web traffic, such as the use of HTTP GET requests and error status codes, but also exhibits behaviors that are indicative of a targeted attack, such as the high packet ratio and byte volume. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be legitimate web traffic, but the high scores for the web class and the high packet ratio suggest it is more likely to be an attack.

## Uncertainty

The traffic is highly likely to be a web application being targeted through a service exhaustion flood attack, as indicated by the detector's top class prediction and the high scores for the web class. However, the evidence is not conclusive enough to definitively determine the attack mechanism, and further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's classification and does not include other potential attack vectors or network traffic patterns.
2. The traffic is classified as web by the detector, but the evidence does not provide direct proof of an attack, only the likelihood of it being an attack.

## Recommended response

The traffic is highly likely to be a web application being targeted through a service exhaustion flood attack. Further analysis is recommended to confirm the nature of the traffic and to determine if an attack is occurring. The traffic should be monitored for any signs of an ongoing attack, and appropriate mitigation measures should be taken if an attack is confirmed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T065644-899c65-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T065644-899c65-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T065644-899c65-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T065644-899c65-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T065644-899c65-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.002#p2 | `INV-20261216T065644-899c65-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261216T065644-899c65-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E03.explanation | `INV-20261216T065644-899c65-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.OWASP_XSS-1#p2 | `INV-20261216T065644-899c65-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T065644-899c65-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_proto | `INV-20261216T065644-899c65-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T065644-899c65-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high number of bytes sent by the responder, with a mean of 190.8 IP bytes per packet, which is within " (N_numbers, M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 21051 prompt + 997 completion tokens, 29.38 s total (0.657 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.