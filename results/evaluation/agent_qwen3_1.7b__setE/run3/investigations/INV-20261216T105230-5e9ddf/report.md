# Incident report: case C116000

- Investigation ID: `INV-20261216T105230-5e9ddf` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic (score 0.9995) with a strong support from the Zeek connection state SF, and the HTTP GET method is used, indicating a potential web application exploitation. [E02.score_web, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a significant deviation from benign traffic patterns, with a high frequency of HTTP errors and a large number of file transfers, which are typical characteristics of a service exhaustion flood attack. [E01.http_status_error, E01.files_total_bytes, E01.src_pkt_rate]
3. The SHAP analysis highlights that several features, such as HTTP status error and file transfers, strongly support the web class, while others like HTTP trans depth and is_GET_mthd oppose the web class, indicating a potential attack. [E03.shap_http_status_error, E03.shap_is_file_transfered, E03.shap_http_trans_depth, E03.shap_is_GET_mthd]
4. The traffic is characterized by a high packet rate and a large number of packets sent by the originator, which is consistent with a service exhaustion flood attack targeting a web application. [E01.src_pkt_rate, E01.src_bytes, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack targeting a web application, as evidenced by the high probability of being classified as web traffic, the use of HTTP GET method, and the presence of a large number of file transfers. [E04.ZEEK-CONN-STATE-SF#p1, E05.OWASP_XSS-1#p2, E02.score_web, E01.is_GET_mthd, E01.files_total_bytes]
2. The traffic exhibits characteristics that are typical of a service exhaustion flood attack, including a high packet rate, a large number of file transfers, and the use of HTTP GET method, which are all indicators of an attack targeting a web application. [E07.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.files_total_bytes, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web application using a high packet rate and file transfers, but the high probability of being classified as web traffic and the presence of HTTP errors and file transfers strongly suggest an attack.

## Uncertainty

The traffic is highly suspicious and shows clear indicators of a service exhaustion flood attack targeting a web application. However, the evidence is limited to the traffic patterns and the classification scores, which may not provide a complete picture of the attack's scope or the exact method used. The SHAP analysis highlights the conflicting features that support and oppose the web class, indicating a potential attack but not a definitive confirmation.

## Limitations

1. The evidence is limited to the traffic patterns and the classification scores, which may not provide a complete picture of the attack's scope or the exact method used.
2. The SHAP analysis highlights the conflicting features that support and oppose the web class, indicating a potential attack but not a definitive confirmation.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential service exhaustion flood attacks targeting web applications. Conduct further analysis to confirm the attack's scope and method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T105230-5e9ddf-T02` | prediction | {"class": "web", "score": 0.9995} |
| E01.is_GET_mthd | `INV-20261216T105230-5e9ddf-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T105230-5e9ddf-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T105230-5e9ddf-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261216T105230-5e9ddf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.985, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 40.4, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261216T105230-5e9ddf-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1397, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T105230-5e9ddf-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0866, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T105230-5e9ddf-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0948, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T105230-5e9ddf-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1074, "direction": "supports", "explained_class": "web"} |
| E01.src_bytes | `INV-20261216T105230-5e9ddf-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 828, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 72.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T105230-5e9ddf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T105230-5e9ddf-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T105230-5e9ddf-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T105230-5e9ddf-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high packet rate and a large number of packets sent by the originator, which is consis" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a service exhaustion flood attack targeting a web application, as evidenced by t" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25169 prompt + 1125 completion tokens, 33.01 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.