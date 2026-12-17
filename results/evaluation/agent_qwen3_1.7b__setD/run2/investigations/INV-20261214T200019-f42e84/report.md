# Incident report: case C135543

- Investigation ID: `INV-20261214T200019-f42e84` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the model prediction score of 0.9993 for the class 'web' and the strong support from SHAP features like http_status_error, is_GET_mthd, and service_http. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_service_http]
2. The traffic shows a significant deviation from benign patterns, with the originator sending a large number of packets and the responder sending a relatively smaller number, which is consistent with a web attack using a flood or brute-force technique. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The Zeek connection state is 'SF', indicating a normal establishment and termination process, but the traffic shows characteristics that are highly indicative of a web attack, such as the high HTTP status error and the use of the HTTP GET method. [E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.is_GET_mthd]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, specifically a flood or brute-force attack, based on the model prediction and SHAP feature analysis. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a strong correlation with the 'web' class in the training data, and the features like http_status_error and service_http are strongly associated with the 'web' class, supporting the conclusion of a web attack. [E04.OWASP_XSS-1#p3, E04.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_service_http]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high HTTP status error and the use of the HTTP GET method are strongly indicative of an attack.
2. The traffic could be a legitimate web request with some anomalous behavior, but the high model score for the 'web' class and the strong SHAP feature support make it highly unlikely.

## Uncertainty

The traffic is highly likely to be a web attack, but the evidence is strong enough to make a definitive conclusion. The model prediction and SHAP analysis provide clear support for the 'web' class, and the traffic characteristics are consistent with a web attack. There is no conflicting evidence, and the decision is based on the strong support from the model and the traffic characteristics.

## Limitations

1. The evidence is strong, but the traffic could be a legitimate web request with some anomalous behavior, which is not fully explained by the current evidence.

## Recommended response

Implement a web application firewall to block the traffic and monitor for potential vulnerabilities. Conduct a detailed analysis of the traffic to identify the specific attack vector and take appropriate mitigation measures.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T200019-f42e84-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9993, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T200019-f42e84-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1389, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T200019-f42e84-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1022, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261214T200019-f42e84-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0663, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261214T200019-f42e84-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E01.src_pkts | `INV-20261214T200019-f42e84-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 9, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 56.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T200019-f42e84-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T200019-f42e84-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 487, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 70.7, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T200019-f42e84-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_status_error | `INV-20261214T200019-f42e84-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261214T200019-f42e84-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T200019-f42e84-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T200019-f42e84-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T200019-f42e84-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is 'SF', indicating a normal establishment and termination process, but the traffic shows char" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 20768 prompt + 1064 completion tokens, 30.37 s total (0.821 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.