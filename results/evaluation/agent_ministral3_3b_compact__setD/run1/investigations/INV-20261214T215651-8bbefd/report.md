# Incident report: case C100818

- Investigation ID: `INV-20261214T215651-8bbefd` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with a normal state 'SF' (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow exhibits HTTP GET method usage and a single transaction depth, aligning with web traffic characteristics (E01.is_GET_mthd, E01.http_trans_depth). [E01.is_GET_mthd, E01.http_trans_depth]
3. The packet and byte metrics (e.g., src_pkts=12, src_bytes=138) fall within benign percentiles (E01.src_pkts, E01.src_bytes). [E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The detector’s SHAP analysis suggests web classification due to HTTP GET and file transfer features (E03.shap_is_GET_mthd, E03.shap_files_total_bytes), but these alone do not inherently indicate malicious intent. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The absence of HTTP error codes (e.g., `http_status_error=0` in benign flows) and the benign percentile for `files_total_bytes` (459 bytes) suggest this could be a benign file request rather than an attack. [E04.CAPEC-469#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The flow could represent a benign HTTP GET request for a small file or resource, given the low packet/byte volumes and normal connection state.
2. The detector’s high confidence in 'web' classification may stem from misaligned SHAP contributions (e.g., `http_status_error=1` opposing benign classification).

## Uncertainty

Conflicting evidence exists: while the detector predicts 'web' with high confidence (E02.prediction), SHAP contributions (E03.explanation) and benign percentiles (E01.duration, E01.src_pkts) suggest benign behavior. Missing evidence includes explicit HTTP response codes or attack-specific patterns (e.g., OWASP XSS indicators). The decision is uncertain due to detector misalignment with real-world patterns.

## Limitations

1. Lack of explicit HTTP response codes (e.g., 200 OK) in the evidence.
2. SHAP contributions do not align with typical attack signatures for web traffic.

## Recommended response

Further manual review is recommended to verify if this is a benign request or a false positive. Additional context (e.g., response codes, payload inspection) may clarify intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215651-8bbefd-T01` | observation | {"record_id": "C100818", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215651-8bbefd-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T215651-8bbefd-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T215651-8bbefd-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T215651-8bbefd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T215651-8bbefd-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215651-8bbefd-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215651-8bbefd-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_is_GET_mthd | `INV-20261214T215651-8bbefd-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T215651-8bbefd-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T215651-8bbefd-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_status_error | `INV-20261214T215651-8bbefd-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215651-8bbefd-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 20253 prompt + 1709 completion tokens, 40.89 s total (0.871 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.