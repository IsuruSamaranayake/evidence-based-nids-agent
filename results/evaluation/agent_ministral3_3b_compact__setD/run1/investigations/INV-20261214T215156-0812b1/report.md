# Incident report: case C027814

- Investigation ID: `INV-20261214T215156-0812b1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state "SF", consistent with a standard HTTP request-response cycle. [E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic includes an HTTP GET method (is_GET_mthd=1) and a single transaction depth (http_trans_depth=1), with payload activity (files_total_bytes=459) exceeding benign 95th percentile thresholds. [E01.is_GET_mthd, E01.http_trans_depth, E01.files_total_bytes]

## Security interpretation

1. The high detector score (0.9996) for the 'web' class is driven by features like HTTP GET usage, transaction depth, and error status (http_status_error=1), which are common in legitimate web interactions, including misconfigured responses or file transfers. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. While benign reference flows rarely include HTTP GET requests with error statuses or file transfers (only 0.0343 share of benign flows), the detector’s classification prioritizes statistical probability over real-world attack mechanisms.
2. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) rules out attack patterns like SYN floods or connection rejection (REJ/S1), which would appear in other classes (e.g., flood, probe).

## Uncertainty

The detector’s classification relies on SHAP values (E03.explanation) that attribute high confidence to benign-like features, but the benign 95th percentile thresholds for `http_status_error` and `files_total_bytes` (E01.http_status_error, E01.files_total_bytes) suggest marginal benign likelihood. No conflicting evidence contradicts the benign decision, but the detector’s model may misclassify benign web interactions with error responses.

## Limitations

1. The detector’s SHAP values do not confirm the *actual* cause of the HTTP error or file transfer—only the model’s classification confidence. The benign 5-95% percentile ranges for `src_bytes` and `dst_bytes` (E01.src_bytes, E01.dst_bytes) do not exclude benign activity, but the high `files_total_byte

## Recommended response

Monitor for repeated or anomalous HTTP interactions (e.g., brute-force attempts or sustained flooding) but do not flag this single event as suspicious unless further investigation confirms misconfiguration or malicious intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215156-0812b1-T01` | observation | {"record_id": "C027814", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T215156-0812b1-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215156-0812b1-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T215156-0812b1-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T215156-0812b1-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T215156-0812b1-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215156-0812b1-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215156-0812b1-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T215156-0812b1-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 19039 prompt + 1691 completion tokens, 39.5 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.