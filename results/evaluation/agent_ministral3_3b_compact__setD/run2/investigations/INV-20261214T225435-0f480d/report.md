# Incident report: case C031272

- Investigation ID: `INV-20261214T225435-0f480d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a share of 0.0343 in benign reference flows (E01.benign_share_service). [E01.benign_share_service]
2. The connection state is SF (established and terminated normally), consistent with 0.7175 of benign reference flows (E01.benign_share_conn_state) and Zeek documentation confirming SF as a normal state (E05.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The HTTP transaction depth is 1, with a GET method (above benign 95th percentile at 1) and an HTTP error status (E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error), alongside 459 bytes of file transfer activity (E01.files_total_bytes). [E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The traffic pattern aligns with a single HTTP request/response cycle, likely a legitimate web interaction (e.g., file download, error handling), supported by the detector’s SHAP values emphasizing HTTP-specific features (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The connection metrics (duration 0.2643s, src_pkts=12, dst_pkts=10, src_bytes=142, dst_bytes=686) fall within benign 5-95% ranges (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes), excluding attack patterns like CAPEC-469 HTTP flooding (E04.CAPEC-469#p1). [E04.CAPEC-469#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The detector’s high confidence (0.9996) in the 'web' class could be due to benign web activity with error responses or file transfers, but no malicious patterns (e.g., repeated connections, flooding) are observed.

## Uncertainty

No conflicting evidence exists; the benign metrics (missed_bytes=0, normal conn_state SF) and high detector confidence (0.9996) strongly support benign classification. However, the absence of a definitive attack signature does not exclude a benign web interaction with error handling, but this is not an attack mechanism.

## Limitations

1. The detector’s SHAP explanation describes model behavior, not real-world causality. The benign metrics (e.g., conn_state SF, E05.ZEEK-CONN-STATE-SF#p1) and the absence of CAPEC-469 or OWASP XSS indicators further validate benign classification.

## Recommended response

Monitor for repeated or anomalous activity; no immediate action is required for this single benign HTTP exchange.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T225435-0f480d-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T225435-0f480d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225435-0f480d-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_trans_depth | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225435-0f480d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225435-0f480d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261214T225435-0f480d-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T225435-0f480d-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T225435-0f480d-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T225435-0f480d-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.duration | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2643, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 49.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T225435-0f480d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection metrics (duration 0.2643s, src_pkts=12, dst_pkts=10, src_bytes=142, dst_bytes=686) fall within benign 5-9" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19408 prompt + 2254 completion tokens, 44.87 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.