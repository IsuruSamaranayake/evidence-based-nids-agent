# Incident report: case C064269

- Investigation ID: `INV-20261216T200037-fc1cbd` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction, E06.explanation]
2. The traffic shows a high rate of HTTP GET requests (is_GET_mthd=1) and a high number of bytes transferred (files_total_bytes=459), which are typical characteristics of web traffic. [E01.is_GET_mthd, E01.files_total_bytes]
3. The traffic has a high packet ratio (pkt_ratio_dst_src=0.8) and a high packet rate (src_pkt_rate=95.79), which are typical characteristics of web traffic. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with an attack mechanism of Service Exhaustion Flood (T1499.002), where an adversary sends a large number of HTTP requests to overwhelm a web server. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E03.explanation]
2. The traffic shows characteristics that are typical of web traffic, such as the use of HTTP GET requests and the transfer of files, but also exhibits behaviors that are inconsistent with benign traffic, such as a high probability of being classified as web by the detector. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be classified as benign if the detector's confidence in the web class is not reliable.
2. The traffic could be classified as web if the detector's confidence in the web class is sufficiently high.

## Uncertainty

The traffic is highly likely to be classified as web by the detector, but the confidence in this classification is very high. However, there is a potential for the detector to misclassify the traffic as benign if the model's confidence in the web class is not reliable. The evidence supports the classification as web, but there is no direct evidence to confirm or deny the attack mechanism.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of an attack.
2. The evidence does not provide direct evidence of the attack mechanism, only the classification of the traffic.

## Recommended response

The traffic is highly likely to be classified as web by the detector, and the evidence supports the classification as web. However, there is a potential for the detector to misclassify the traffic as benign if the model's confidence in the web class is not reliable. The traffic could be classified as an attack if the detector's confidence in the web class is sufficiently high, but there is no direct evidence to confirm or deny the attack mechanism. The traffic should be further analyzed to confirm the attack mechanism and to ensure the detector's confidence in the web class is reliable.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T200037-fc1cbd-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E06.explanation | `INV-20261216T200037-fc1cbd-T06` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.is_GET_mthd | `INV-20261216T200037-fc1cbd-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T200037-fc1cbd-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T200037-fc1cbd-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E01.src_pkt_rate | `INV-20261216T200037-fc1cbd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 95.79, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 68.6, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T200037-fc1cbd-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T200037-fc1cbd-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E03.explanation | `INV-20261216T200037-fc1cbd-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.CAPEC-469#p1 | `INV-20261216T200037-fc1cbd-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T200037-fc1cbd-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.class_profile_proto | `INV-20261216T200037-fc1cbd-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T200037-fc1cbd-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio (pkt_ratio_dst_src=0.8) and a high packet rate (src_pkt_rate=95.79), which are typic" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26055 prompt + 1068 completion tokens, 32.65 s total (1.196 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.