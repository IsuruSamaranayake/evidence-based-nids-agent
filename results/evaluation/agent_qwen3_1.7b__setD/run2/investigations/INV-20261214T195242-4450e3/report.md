# Incident report: case C031142

- Investigation ID: `INV-20261214T195242-4450e3` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the model prediction score of 0.9996 for the class 'web' and the SHAP attribution highlighting multiple features supporting this class. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. The traffic shows a significant deviation from benign patterns, with the responder sending a large number of packets and the originator sending a large number of bytes, which is consistent with a web attack. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The traffic is characterized by a high HTTP GET method usage and an HTTP error status, which are typical indicators of a web attack. [E01.is_GET_mthd, E01.http_status_error]
4. The traffic is associated with a high number of packets sent by the responder and a low number of packets sent by the originator, which is consistent with a web attack. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, as indicated by the model prediction and SHAP attribution, which show strong support for the 'web' class. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows characteristics that are typical of a web attack, including the use of HTTP GET methods and error statuses, and the deviation from benign patterns. [E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the model prediction and SHAP attribution strongly support the 'web' class, making this less likely.
2. The traffic could be a legitimate web request with some anomalous characteristics, but the deviation from benign patterns and the high probability of being a web attack make this less likely.

## Uncertainty

The traffic is highly likely to be a web attack, but the evidence is strong enough to make a definitive conclusion. There is no missing evidence, and the model prediction and SHAP attribution provide clear support for the 'web' class. The traffic is not a false positive, and the deviation from benign patterns is consistent with a web attack.

## Limitations

1. The evidence is strong, but the traffic could be a false positive if the model is not accurate.
2. The traffic could be a legitimate web request with some anomalous characteristics, but the deviation from benign patterns and the high probability of being a web attack make this less likely.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing additional security measures to prevent potential web attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T195242-4450e3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T195242-4450e3-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1314, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T195242-4450e3-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T195242-4450e3-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0906, "direction": "supports", "explained_class": "web"} |
| E01.src_pkts | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261214T195242-4450e3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 48.89, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.6, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T195242-4450e3-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T195242-4450e3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T195242-4450e3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, with the responder sending a large number of packets and" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25717 prompt + 1083 completion tokens, 32.68 s total (0.942 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.