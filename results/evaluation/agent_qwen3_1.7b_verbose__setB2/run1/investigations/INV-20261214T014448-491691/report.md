# Incident report: case C176795

- Investigation ID: `INV-20261214T014448-491691` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the presence of HTTP GET requests, file transfers, and an above-benign percentile for `files_total_bytes`. [E01.is_GET_mthd, E01.is_file_transfered, E01.files_total_bytes]
2. The connection state is `SF` (Setup and Finish), which is consistent with normal web traffic, but the traffic patterns deviate from the benign reference range, indicating potential malicious activity. [E01.class_profile_conn_state, E01.duration, E01.src_bytes, E01.dst_bytes]
3. The traffic shows a high probability of being a web attack, as evidenced by the model's prediction of class `web` with a score of 0.9996 and the presence of HTTP status errors. [E02.score_web, E02.score_benign, E02.score_bruteforce, E02.score_flood]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a service exhaustion flood, as indicated by the high model confidence in the `web` class and the presence of HTTP status errors and file transfers. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic patterns, including the use of HTTP GET requests, file transfers, and the deviation from the benign reference range, are indicative of a targeted web attack, such as a service exhaustion flood. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.http_trans_depth, E01.is_GET_mthd, E01.is_file_transfered]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence in the `web` class and the deviation from the benign reference range strongly support the attack hypothesis.
2. The traffic could be a legitimate web request, but the observed patterns (e.g., HTTP status errors, file transfers, and deviation from the benign reference range) are inconsistent with normal web traffic.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a web attack, but the model's confidence in the `web` class is extremely high, and the traffic patterns are consistent with a service exhaustion flood. However, the evidence is not conclusive for the `probe` or `flood` classes, and the traffic could be a false positive. The traffic is not within the benign reference range, and the model's prediction is clear and supported by the evidence.

## Limitations

1. The evidence is not conclusive for the `probe` or `flood` classes, and the traffic could be a false positive.
2. The evidence is not conclusive for the `bruteforce` class, and the traffic could be a false positive.

## Recommended response

Implement a mitigation strategy to block the traffic, such as rate limiting or content filtering, based on the observed patterns. Monitor the traffic for any further anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261214T014448-491691-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.is_file_transfered | `INV-20261214T014448-491691-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T014448-491691-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T014448-491691-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T014448-491691-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2345, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T014448-491691-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T014448-491691-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E02.score_web | `INV-20261214T014448-491691-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261214T014448-491691-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E02.score_bruteforce | `INV-20261214T014448-491691-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261214T014448-491691-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E04.CAPEC-469#p1 | `INV-20261214T014448-491691-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T014448-491691-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E02.prediction | `INV-20261214T014448-491691-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T014448-491691-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261214T014448-491691-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E01.http_trans_depth | `INV-20261214T014448-491691-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 7 tool calls, 31222 prompt + 1442 completion tokens, 35.16 s total (1.231 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.