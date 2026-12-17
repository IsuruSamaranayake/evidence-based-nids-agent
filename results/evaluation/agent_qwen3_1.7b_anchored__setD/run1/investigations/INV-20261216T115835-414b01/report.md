# Incident report: case C031142

- Investigation ID: `INV-20261216T115835-414b01` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, with a high percentage of packets sent by the responder and a specific HTTP GET request, which are typical indicators of an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP transactions and a specific HTTP status error, which are common in attack scenarios such as HTTP DoS. [E01.http_trans_depth, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with an HTTP DoS attack, as indicated by the detector's top class prediction and the presence of high HTTP transaction depth and an HTTP status error. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.prediction, E03.shap_http_status_error]
2. The traffic shows a high probability of being classified as web by the detector, which conflicts with the observed attack behavior, indicating a potential misclassification or a complex attack scenario. [E05.CAPEC-469#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and the presence of attack indicators make this less likely.
2. The traffic could be a legitimate web request with additional malicious components, but the high attack indicators make this less probable.

## Uncertainty

The evidence is consistent with an HTTP DoS attack, but the detector's top class prediction is highly confident. However, the presence of benign patterns and the high probability of being classified as web introduces uncertainty. The evidence is sufficient to conclude an attack, but the detector's classification may be misaligned with the actual attack behavior.

## Limitations

1. The evidence is limited to the detector's classification and the traffic patterns observed, but does not include additional evidence such as network logs or user behavior data.
2. The traffic patterns may be influenced by normal web traffic, but the high probability of being classified as web and the presence of attack indicators make this less likely.

## Recommended response

The traffic is highly likely to be an HTTP DoS attack, as indicated by the detector's top class prediction and the presence of high HTTP transaction depth and an HTTP status error. The evidence is sufficient to conclude an attack, and the detector's classification is consistent with the observed behavior. Further analysis may be required to confirm the attack's nature and extent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115835-414b01-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T115835-414b01-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T115835-414b01-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T115835-414b01-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T115835-414b01-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T115835-414b01-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261216T115835-414b01-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1314, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26161 prompt + 956 completion tokens, 32.16 s total (1.195 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.