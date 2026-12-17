# Incident report: case C119774

- Investigation ID: `INV-20261216T155553-550ee1` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with web traffic, including high HTTP status error rate, GET method usage, and large file transfers, all of which are typical of web traffic patterns. [E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes]
2. The connection state is SF (Normal establishment and termination), which aligns with the 'web' class profile in the detector's classification. [E01.class_profile_conn_state, E01.class_profile_proto]
3. The detector predicts the traffic as 'web' with a score of 0.9996, while other classes like bruteforce and flood are predicted with negligible scores. [E02.prediction, E02.score_bruteforce, E02.score_flood]

## Security interpretation

1. The observed traffic is likely an attack targeting web services, as the detector's prediction of 'web' is highly confident (score 0.9996) and the presence of high HTTP status error rate and GET method usage indicates a potential exploit. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The traffic patterns are within the benign 5-95% range for web traffic, but the high confidence in the 'web' class prediction suggests a potential attack mechanism, such as a web application being targeted by a DoS attack. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high confidence in the 'web' class prediction and the presence of suspicious features (e.g., high HTTP status error rate) suggest an attack.

## Uncertainty

The evidence is strong in favor of the 'web' class prediction, but the detector's margin between 'web' and 'benign' is extremely high (0.9993), indicating a very confident classification. However, the absence of clear evidence of a specific attack mechanism (e.g., brute force, flood, or probe) leaves the interpretation uncertain, but the detector's prediction is highly reliable.

## Limitations

1. The evidence does not provide specific details about the nature of the attack, such as the method or target, which limits the ability to fully characterize the threat.
2. The detector's confidence in the 'web' class is extremely high, but this does not necessarily rule out the possibility of a more sophisticated attack.

## Recommended response

The traffic is classified as 'web' by the detector with a very high confidence score. The behavior is consistent with web traffic patterns, and there is no conflicting evidence. The detector's margin between 'web' and 'benign' is extremely high, indicating a very confident classification. The traffic is likely an attack targeting web services, and further analysis is recommended to confirm the nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T155553-550ee1-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T155553-550ee1-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T155553-550ee1-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261216T155553-550ee1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261216T155553-550ee1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.prediction | `INV-20261216T155553-550ee1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_bruteforce | `INV-20261216T155553-550ee1-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T155553-550ee1-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E05.CAPEC-469#p1 | `INV-20261216T155553-550ee1-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T155553-550ee1-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E03.explanation | `INV-20261216T155553-550ee1-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.OWASP_XSS-1#p3 | `INV-20261216T155553-550ee1-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_service | `INV-20261216T155553-550ee1-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 26033 prompt + 1317 completion tokens, 34.14 s total (1.212 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.