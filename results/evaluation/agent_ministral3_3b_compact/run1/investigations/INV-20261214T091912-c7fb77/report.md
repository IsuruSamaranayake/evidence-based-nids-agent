# Incident report: case C114204

- Investigation ID: `INV-20261214T091912-c7fb77` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF' (established and terminated), which is common in benign web traffic. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The flow duration, packet counts, and payload bytes are within the benign 5-95% percentile ranges, despite elevated values for `files_total_bytes` (459 bytes) and `http_status_error` (1). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The `http_status_error` and `files_total_bytes` metrics suggest potential file transfer activity, which could indicate benign file uploads or legitimate web interactions. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The `is_GET_mthd` (HTTP GET method) and `http_trans_depth` (transaction depth = 1) are statistically rare in benign flows but align with common web requests.
2. The detector’s high confidence in the 'web' class (score 0.9996) is driven by SHAP contributions from HTTP-specific features, but this does not confirm malicious intent.

## Uncertainty

The evidence conflicts with benign expectations for `files_total_bytes` and `http_status_error` but lacks definitive indicators of malicious intent (e.g., no OOB packets, no repeated connection attempts). The decision relies on the detector’s prediction, which may misclassify benign web activity. **Insufficient evidence to confirm an attack.**

## Limitations

1. E01.missed_bytes = 0 (no capture gaps) is unavailable for deeper analysis of packet loss or anomalies.
2. No additional context (e.g., user IP reputation, server-side logs) to validate benign intent.

## Recommended response

Monitor for follow-up activity (e.g., repeated requests, error responses) or escalate to human review if further investigation is warranted.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T091912-c7fb77-T01` | observation | {"record_id": "C114204", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T091912-c7fb77-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T091912-c7fb77-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T091912-c7fb77-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T091912-c7fb77-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1542, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T091912-c7fb77-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T091912-c7fb77-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T091912-c7fb77-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T091912-c7fb77-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T091912-c7fb77-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T091912-c7fb77-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T091912-c7fb77-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow duration, packet counts, and payload bytes are within the benign 5-95% percentile ranges, despite elevated valu" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15185 prompt + 1115 completion tokens, 31.66 s total (0.654 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.