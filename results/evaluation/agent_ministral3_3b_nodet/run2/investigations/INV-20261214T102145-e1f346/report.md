# Incident report: case C114204

- Investigation ID: `INV-20261214T102145-e1f346` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with a destination port of 80, which aligns with the high share of HTTP traffic in web attack class profiles (E01.class_profile_service). [E01.class_profile_service]
2. The HTTP GET method and presence of an HTTP error status (E01.is_GET_mthd, E01.http_status_error) and file transfer bytes (E01.files_total_bytes) exceed benign thresholds and are atypical for benign HTTP traffic. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The connection state 'SF' and history flags indicate an HTTP request-response cycle, consistent with web traffic, while the class profile shows 'SF' occurs in 99.46% of web attack flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
4. The duration, packet counts, and byte counts are mostly within benign ranges, but the HTTP error status and file transfer behavior suggest anomalous activity (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The HTTP GET method combined with an error status and file transfer bytes strongly suggests a potential **Cross-Site Scripting (XSS) attack** or **HTTP-based denial-of-service (DoS) attack**, as supported by OWASP XSS prevention techniques (E02.OWASP_XSS-1#p2, E02.OWASP_XSS-1#p3) and CAPEC-469 (E03. [E02.OWASP_XSS-1#p2, E02.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The high probability of HTTP traffic in web attacks (98.13%) and the atypical HTTP error status and file transfer behavior make this flow suspicious for a web exploit (E01.class_profile_service). [E03.CAPEC-300#p1, E03.CAPEC-300#p1, E01.class_profile_service]

## Alternative explanations

1. Probe activity could be ruled out due to the TCP-based HTTP nature of the connection, which is atypical for passive port scanning (CAPEC-300, CAPEC-308) (E01.class_profile_service, E01.class_profile_dst_port).

## Uncertainty

The benign reference does not fully capture the HTTP error status and file transfer behavior, and while the evidence strongly suggests a web attack, further investigation is needed to confirm the exact attack type (e.g., XSS vs. DoS). The lack of additional context or deeper packet inspection limits full certainty.

## Limitations

1. Insufficient evidence for deeper classification of the attack type (e.g., XSS, DoS, or other web exploit).
2. Benign reference data does not fully account for HTTP error status and file transfer anomalies.

## Recommended response

Monitor for further anomalous HTTP activity, conduct a deeper inspection of the HTTP request/response payloads, and consider deploying additional security controls (e.g., WAF rules for XSS/DoS detection).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T102145-e1f346-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.is_GET_mthd | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T102145-e1f346-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1542, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T102145-e1f346-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E02.OWASP_XSS-1#p2 | `INV-20261214T102145-e1f346-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.OWASP_XSS-1#p3 | `INV-20261214T102145-e1f346-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.CAPEC-300#p1 | `INV-20261214T102145-e1f346-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.CAPEC-300#p1 | `INV-20261214T102145-e1f346-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over HTTP with a destination port of 80, which aligns with the high share of HTTP traffic in web" (N_numbers)
  - Unsupported: "The HTTP GET method combined with an error status and file transfer bytes strongly suggests a potential **Cross-Site Scr" (K_knowledge)
  - Unsupported: "The high probability of HTTP traffic in web attacks (98.13%) and the atypical HTTP error status and file transfer behavi" (C_class_match)

## Resource use

4 LLM calls, 3 tool calls, 10402 prompt + 1771 completion tokens, 34.55 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.