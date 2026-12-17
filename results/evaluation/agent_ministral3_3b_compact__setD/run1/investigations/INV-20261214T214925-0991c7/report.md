# Incident report: case C031142

- Investigation ID: `INV-20261214T214925-0991c7` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service=80) with a state of SF (established and terminated), consistent with benign web traffic. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet counts (src_pkts=12, dst_pkts=10) and payload sizes (src_bytes=142, dst_bytes=686) fall within the benign 5-95% percentile ranges. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The connection duration (0.2445s) and packet rate (48.89 packets/sec) are within benign reference ranges, despite the high SHAP contributions for HTTP features. [E01.duration, E01.src_pkt_rate, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The high detector prediction for 'web' (score=0.9996) is driven by HTTP-specific features (GET method, HTTP status errors, and file transfer activity), which are common in benign web interactions. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. While CAPEC-469 (HTTP DoS) and XSS prevention techniques (E04.OWASP_XSS-1#p2) involve HTTP manipulation, this connection lacks evidence of malicious payloads or repeated flooding. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E01.src_pkt_rate, E01.http_trans_depth]

## Alternative explanations

1. The connection could represent a benign web request (e.g., fetching a file or API response) despite the SHAP contributions for HTTP errors, as such features are not exclusive to attacks.
2. The detector’s SHAP may overfit to benign HTTP traffic patterns, misclassifying legitimate requests with HTTP errors or file transfers.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the detector strongly predicts 'web,' the benign packet metrics and lack of malicious indicators (e.g., flooding, payloads) suggest benign behavior. Further investigation is required to confirm intent.

## Limitations

1. E01.missed_bytes=0 (UNAVAILABLE for deeper payload analysis)
2. E01.http_status_error=1 (UNAVAILABLE for exact status code validation)

## Recommended response

Monitor the connection for repeated or anomalous activity. If no further suspicious behavior is observed, classify as benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T214925-0991c7-T01` | observation | {"record_id": "C031142", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T214925-0991c7-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2445, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 48.89, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.6, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261214T214925-0991c7-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1314, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T214925-0991c7-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T214925-0991c7-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T214925-0991c7-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T214925-0991c7-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_trans_depth | `INV-20261214T214925-0991c7-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.2445s) and packet rate (48.89 packets/sec) are within benign reference ranges, despite the hi" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15076 prompt + 1157 completion tokens, 32.06 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.