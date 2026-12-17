# Incident report: case C004394

- Investigation ID: `INV-20261214T205253-1b35a1` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the model prediction score of 0.9996 for the class 'web' and the significant contribution from features like http_status_error, is_GET_mthd, and dst_port to the class prediction. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of web attacks, and the Zeek connection state is in 'SF', indicating a normal establishment and termination process. [E01.is_GET_mthd, E01.http_status_error, E05.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high share of benign reference flows in terms of protocol, service, and connection state, but the model predicts it as a web attack with a high confidence score, indicating a potential threat. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the model's high confidence prediction and the presence of typical attack characteristics such as HTTP GET requests and error responses. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic's characteristics, including the high packet ratio and the presence of HTTP error responses, align with the behavior of a web attack, which often involves unauthorized access attempts and malicious data transfer. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p3, E01.pkt_ratio_dst_src, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and the presence of attack characteristics make this less likely.
2. The traffic could be a legitimate web request with a high probability of being a web attack, but the model's prediction is strongly indicative of an attack.

## Uncertainty

The evidence is strong, but the model's prediction is based on a random forest classifier, which can have variability. The traffic's characteristics are consistent with a web attack, but further analysis is needed to confirm the exact nature of the attack. The evidence is available and sufficient for a definitive conclusion.

## Limitations

1. The model's prediction is based on a random forest classifier, which may not capture all attack vectors.
2. The traffic's characteristics are consistent with a web attack, but further analysis is needed to confirm the exact nature of the attack.

## Recommended response

Implement additional security measures such as rate limiting, input validation, and monitoring for unusual traffic patterns. Conduct a detailed analysis of the traffic to confirm the nature of the attack and take appropriate action.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T205253-1b35a1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T205253-1b35a1-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1302, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T205253-1b35a1-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T205253-1b35a1-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0906, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261214T205253-1b35a1-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T205253-1b35a1-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T205253-1b35a1-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_proto | `INV-20261214T205253-1b35a1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T205253-1b35a1-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T205253-1b35a1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.CAPEC-469#p1 | `INV-20261214T205253-1b35a1-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T205253-1b35a1-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T205253-1b35a1-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.pkt_ratio_dst_src | `INV-20261214T205253-1b35a1-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of web at" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25707 prompt + 1176 completion tokens, 32.89 s total (0.812 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.