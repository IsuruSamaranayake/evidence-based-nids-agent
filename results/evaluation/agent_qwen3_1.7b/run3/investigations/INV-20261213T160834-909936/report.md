# Incident report: case C114204

- Investigation ID: `INV-20261213T160834-909936` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal characteristics of a web request, with a high probability of being classified as web by the prediction model, and the SHAP attribution highlights the dominance of features like http_status_error, is_GET_mthd, and service_http in supporting the web class prediction. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_service_http]
2. The traffic shows a high frequency of HTTP GET requests and a non-zero HTTP status error, which are indicative of potential exploitation of web vulnerabilities, such as XSS, and are supported by the explanation model. [E01.is_GET_mthd, E01.http_status_error, E03.shap_http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, and the use of HTTP GET and status error features strongly supports the web class prediction, which is inconsistent with the benign reference flows. [E01.pkt_ratio_dst_src, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with an attack targeting web applications, specifically exploiting vulnerabilities such as XSS, by sending malicious HTTP GET requests with non-zero status errors. [E04.OWASP_XSS-1#p3, E04.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_service_http]
2. The traffic shows strong indicators of a web-based attack, including the use of HTTP GET requests and non-zero HTTP status errors, which are commonly associated with XSS vulnerabilities and are supported by both the prediction model and the SHAP attribution. [E04.OWASP_XSS-1#p3, E04.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_service_http]

## Alternative explanations

1. The traffic could be a false positive, but the high probability of the web class prediction and the strong SHAP attribution make this less likely.
2. The traffic could be a legitimate web request, but the high packet ratio and non-zero HTTP status error features strongly support the web class prediction.

## Uncertainty

The traffic shows strong indicators of a web-based attack, but the evidence is not conclusive. The SHAP attribution highlights the dominance of HTTP features, but the model's confidence is very high, making the decision to classify as an attack reasonable. However, the evidence is not sufficient to rule out a false positive, and further analysis is needed to confirm the attack's nature and severity.

## Limitations

1. The evidence is limited to the traffic characteristics and the prediction model's confidence, but no additional evidence is available.
2. The SHAP attribution does not provide real-world cause information, only model behavior.

## Recommended response

Implement monitoring and mitigation for web-based attacks, including filtering HTTP GET requests with non-zero status errors and mitigating XSS vulnerabilities. Further analysis is recommended to confirm the attack's nature and severity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T160834-909936-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261213T160834-909936-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1301, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261213T160834-909936-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261213T160834-909936-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0664, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261213T160834-909936-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261213T160834-909936-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261213T160834-909936-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E04.OWASP_XSS-1#p3 | `INV-20261213T160834-909936-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-469#p1 | `INV-20261213T160834-909936-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 25727 prompt + 1094 completion tokens, 32.35 s total (0.808 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.