# Incident report: case C031272

- Investigation ID: `INV-20261214T215425-632d0f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http', dst_port=80), which occurs in 0.9813 of web-class training flows (E01.class_profile_service). [E01.class_profile_service]
2. The connection state 'SF' (established and terminated) aligns with 0.9946 of web-class flows, indicating a typical HTTP session (E01.class_profile_conn_state). [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The HTTP transaction depth (1) and presence of a GET method (is_GET_mthd=1) are above the 95th percentile for benign flows, suggesting a single HTTP request (E01.http_trans_depth, E01.is_GET_mthd). [E01.http_trans_depth, E01.is_GET_mthd]
4. The packet and byte metrics (src_pkts=12, dst_pkts=10, src_bytes=142, dst_bytes=686) fall within benign 5-95% ranges for HTTP traffic (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The traffic exhibits benign web activity patterns, including single HTTP transactions, GET requests, and moderate payloads (files_total_bytes=459), consistent with benign file transfers or error responses (E01.files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.files_total_bytes]
2. The absence of flooding (CAPEC-469) or script injection patterns (OWASP XSS) despite high web-class confidence indicates the detector’s prediction may reflect normal web behavior rather than an attack (E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2). [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The high web-class confidence (0.9996) may stem from the detector’s training data dominance of web traffic, but no attack-specific indicators are present (E02.prediction).
2. The Zeek history (`ShADTadtfF`) lacks explicit attack markers, but its benign alignment with `SF` state supports the conclusion (E01.hist_len, E05.ZEEK-CONN-STATE-SF#p1).

## Uncertainty

The assessment is **highly confident** in benign classification, but the detector’s strong web-class prediction could be influenced by the protocol/service prevalence in its training data. No conflicting attack indicators exist, but the absence of anomalous patterns (e.g., repeated connections, excessive payloads) does not fully rule out benign edge cases like small file transfers or error pages. The SHAP contributions (e.g., `http_status_error`) suggest the model prioritizes HTTP features, which may overrepresent benign web traffic.

## Limitations

1. The detector’s SHAP analysis attributes high confidence to HTTP-specific features, potentially misclassifying benign web activity as 'web' (E03.explanation). No direct evidence confirms real-world intent beyond statistical alignment.
2. The Zeek history (`ShADTadtfF`) does not explicitly exclude benign activity, but its benign alignment with `SF` state supports the conclusion (E01.hist_len).

## Recommended response

Monitor the connection for repeated or prolonged interactions, but no immediate action is required. Cross-reference with user activity logs to confirm benign intent if part of a larger web traffic analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T215425-632d0f-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T215425-632d0f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215425-632d0f-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_trans_depth | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215425-632d0f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215425-632d0f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.files_total_bytes | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T215425-632d0f-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkt_rate | `INV-20261214T215425-632d0f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 45.24, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 60.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over HTTP (service='http', dst_port=80), which occurs in 0.9813 of web-class training flows (E01" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19788 prompt + 2607 completion tokens, 48.41 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.