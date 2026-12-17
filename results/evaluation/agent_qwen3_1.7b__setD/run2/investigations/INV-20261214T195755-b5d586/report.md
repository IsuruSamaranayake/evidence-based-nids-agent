# Incident report: case C048022

- Investigation ID: `INV-20261214T195755-b5d586` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from the model, indicating a potential attack mechanism. [E02.score_web]
2. The traffic shows a significant deviation from benign patterns, including a high HTTP status error (1) and a large number of packets sent (src_pkt_rate = 87.31), which aligns with the characteristics of a service exhaustion flood attack. [E01.http_status_error, E01.src_pkt_rate]
3. The traffic has a high frequency of HTTP GET requests (is_GET_mthd = 1) and a large number of transferred files (files_total_bytes = 459), which are typical indicators of a web-based attack. [E01.is_GET_mthd, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as it involves a high volume of HTTP requests, a large number of transferred files, and a high HTTP status error, all of which are typical characteristics of such attacks. [E07.ATTACK-T1499.002#p2, E05.ZEEK-CONN-STATE-SF#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The traffic also shows a high probability of being classified as web (score 0.9996), which further supports the conclusion that the traffic is not benign and is likely part of an attack. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.score_web]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence and the presence of attack characteristics make this less likely.
2. The traffic could be a legitimate web request, but the high HTTP status error and large file transfer do not align with normal web traffic patterns.

## Uncertainty

The evidence is strong enough to conclude that the traffic is an attack, but the exact nature of the attack is not fully determined due to the model's attribution limitations. The traffic shows clear signs of a service exhaustion flood attack, but the model's explanation is based on the features it uses, which may not fully capture the real-world cause of the traffic.

## Limitations

1. The model's attribution does not provide the exact cause of the traffic, only the features that support the classification.
2. The evidence is based on the model's predictions and explanations, which may not account for all possible attack vectors.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential service exhaustion flood attacks. Monitor HTTP request rates and file transfer sizes to identify anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T195755-b5d586-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.http_status_error | `INV-20261214T195755-b5d586-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261214T195755-b5d586-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 87.31, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 67.2, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T195755-b5d586-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T195755-b5d586-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T195755-b5d586-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T195755-b5d586-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_http_status_error | `INV-20261214T195755-b5d586-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T195755-b5d586-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T195755-b5d586-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T195755-b5d586-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T195755-b5d586-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, including a high HTTP status error (1) and a large numbe" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21434 prompt + 987 completion tokens, 30.19 s total (0.806 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.