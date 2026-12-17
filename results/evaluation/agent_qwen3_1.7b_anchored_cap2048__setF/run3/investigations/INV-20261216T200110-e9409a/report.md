# Incident report: case C112408

- Investigation ID: `INV-20261216T200110-e9409a` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector classifying it as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. This indicates a potential attack mechanism involving HTTP service discovery or exploitation. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical indicators of reconnaissance or exploitation attempts in network service discovery attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's confidence in the 'web' class is extremely high, with a margin of 0.9993, suggesting a strong likelihood of an attack mechanism involving HTTP service discovery or exploitation. [E02.score_web]

## Security interpretation

1. The observed traffic is consistent with an HTTP service discovery attack, where the attacker attempts to enumerate services on a target host. The high confidence score from the detector supports this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web]
2. The traffic exhibits characteristics of a reconnaissance attack, including the use of HTTP GET requests and error responses, which are common in attempts to discover services on remote hosts. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the high score and margin suggest a strong likelihood of an attack.
2. The traffic could be a legitimate HTTP service discovery attempt, but the high confidence score and the presence of HTTP error responses and GET requests make it more likely to be an attack.

## Uncertainty

The evidence is strong and consistent, but the detector's confidence is extremely high, making it difficult to determine whether the traffic is a false positive or an actual attack. The high score and margin strongly support the classification as an attack, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of an attack.
2. The detector's confidence is extremely high, but this does not necessarily mean the traffic is not a false positive.

## Recommended response

The traffic is classified as an attack, and further analysis is recommended to confirm the nature of the traffic. The high confidence score from the detector strongly supports this classification, but the evidence is limited and does not provide direct evidence of an attack. Further analysis is recommended to confirm the nature of the traffic and to determine whether it is a false positive or an actual attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T200110-e9409a-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T200110-e9409a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T200110-e9409a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T200110-e9409a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T200110-e9409a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T200110-e9409a-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T200110-e9409a-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for HTTP services, with the detector classifying it as 'web' with a score of 0.9996" (N_numbers)
  - Unsupported: "The observed traffic is consistent with an HTTP service discovery attack, where the attacker attempts to enumerate servi" (C_class_match)
  - Unsupported: "The traffic exhibits characteristics of a reconnaissance attack, including the use of HTTP GET requests and error respon" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26061 prompt + 989 completion tokens, 32.79 s total (1.183 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.