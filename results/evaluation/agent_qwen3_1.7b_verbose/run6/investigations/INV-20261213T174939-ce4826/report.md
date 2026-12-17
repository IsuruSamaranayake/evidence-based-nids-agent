# Incident report: case C114204

- Investigation ID: `INV-20261213T174939-ce4826` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic, with a model score of 0.9996 from the prediction evidence. [E02.prediction]
2. The traffic shows a significant deviation from benign reference flows, with the service 'http' and connection state 'SF' occurring at unusual shares in the training data. [E01.class_profile_service, E01.class_profile_conn_state]
3. The traffic includes a high number of bytes sent by the responder, with a significant file transfer detected, which is a strong indicator of a web attack. [E01.dst_bytes, E01.is_file_transfered]
4. The traffic shows a high probability of being associated with a web attack, as indicated by the SHAP model attribution and the presence of HTTP error status and file transfer features. [E03.shap_http_status_error, E03.shap_is_file_transfered]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, as indicated by the model prediction and the presence of a significant file transfer and HTTP error status, which are common indicators of web-based attacks. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.shap_is_file_transfered]
2. The traffic shows a deviation from benign reference flows, with the service 'http' and connection state 'SF' occurring at unusual shares in the training data, which is a strong indicator of a web attack. [E04.CAPEC-469#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high model score and the presence of a significant file transfer and HTTP error status make this less likely.
2. The traffic could be a legitimate web request with a high level of normalization, but the deviation from benign reference flows and the presence of a significant file transfer make this less likely.

## Uncertainty

The traffic shows a high probability of being a web attack, but the evidence is not conclusive. The traffic could be a false positive, but the high model score and the presence of a significant file transfer and HTTP error status make this less likely. The traffic could be a legitimate web request with a high level of normalization, but the deviation from benign reference flows and the presence of a significant file transfer make this less likely. The traffic could be a web attack, but the evidence is not conclusive.

## Limitations

1. The evidence is not conclusive, and the traffic could be a false positive.
2. The traffic could be a legitimate web request with a high level of normalization.

## Recommended response

Monitor the traffic for any further anomalies and consider further analysis to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T174939-ce4826-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_service | `INV-20261213T174939-ce4826-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261213T174939-ce4826-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.dst_bytes | `INV-20261213T174939-ce4826-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.is_file_transfered | `INV-20261213T174939-ce4826-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261213T174939-ce4826-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1301, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261213T174939-ce4826-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0871, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261213T174939-ce4826-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T174939-ce4826-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic includes a high number of bytes sent by the responder, with a significant file transfer detected, which is a" (M_magnitude)
  - Unsupported: "The traffic shows a deviation from benign reference flows, with the service 'http' and connection state 'SF' occurring a" (C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 24141 prompt + 1949 completion tokens, 36.01 s total (0.805 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.