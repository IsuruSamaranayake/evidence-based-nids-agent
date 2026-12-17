# Incident report: case C072239

- Investigation ID: `INV-20261216T175132-eae82e` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the connection state being SF, and the HTTP GET method being used, which is a common indicator of legitimate web traffic. [E01.is_GET_mthd, E01.http_status_error, E01.http_trans_depth, E01.class_profile_proto]
2. The traffic shows a high probability of being classified as web by the detector, with a score of 0.9996, and the detector's top class is web, indicating a potential attack. [E02.score_web, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
3. The traffic has a high likelihood of being a web attack due to the presence of HTTP GET requests, error status codes, and file transfer data, which are typical indicators of web-based attacks. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes, E03.shap_files_total_bytes]
4. The traffic shows a high probability of being a web attack, with the detector's top class being web and the margin between the top class and the second class being 0.9993, indicating a strong confidence in the attack classification. [E02.score_web, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the presence of typical web attack indicators such as HTTP GET requests, error status codes, and file transfer data. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E02.score_web, E02.prediction, E03.shap_http_status_error]
2. The traffic shows a high probability of being a web attack, with the detector's top class being web and the margin between the top class and the second class being 0.9993, indicating a strong confidence in the attack classification. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E02.score_web, E02.prediction, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of typical web attack indicators make it unlikely.
2. The traffic could be a brute force attack, but the high score for the web class and the presence of HTTP GET requests and error status codes make it unlikely.

## Uncertainty

The traffic shows a high probability of being a web attack, but the evidence is not conclusive. The detector's top class is web, and the margin between the top class and the second class is 0.9993, indicating a strong confidence in the attack classification. However, the evidence is limited, and there is a possibility of false positives or other attack types.

## Limitations

1. The evidence is limited, and there is a possibility of false positives or other attack types.
2. The evidence does not provide enough information to confirm the attack type or the exact nature of the attack.

## Recommended response

The traffic is highly likely to be a web attack, with the detector's top class being web and the margin between the top class and the second class being 0.9993. The traffic shows a high probability of being a web attack, and the evidence is limited, but the detector's top class is web, indicating a strong confidence in the attack classification. The traffic could be a web attack, but further investigation is needed to confirm the attack type or the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261216T175132-eae82e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T175132-eae82e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T175132-eae82e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261216T175132-eae82e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.score_web | `INV-20261216T175132-eae82e-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.prediction | `INV-20261216T175132-eae82e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T175132-eae82e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1357, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T175132-eae82e-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E01.files_total_bytes | `INV-20261216T175132-eae82e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_files_total_bytes | `INV-20261216T175132-eae82e-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E05.CAPEC-469#p1 | `INV-20261216T175132-eae82e-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T175132-eae82e-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 26/26
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 25443 prompt + 1226 completion tokens, 33.74 s total (1.204 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.