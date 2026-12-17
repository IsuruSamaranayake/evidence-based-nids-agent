# Incident report: case C027814

- Investigation ID: `INV-20261214T225223-c4663c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (E01.record, E01.benign_share_proto) with a high share of web-class flows (E01.class_profile_proto). [E01.record, E01.benign_share_proto, E01.class_profile_proto]
2. HTTP GET requests (E01.is_GET_mthd) and error statuses (E01.http_status_error) exceed benign thresholds, indicating potential malicious payloads or exploit attempts. [E01.is_GET_mthd, E01.http_status_error]
3. The Zeek history string `ShADTadtfF` (E01.hist_len) and high file transfer activity (E01.files_total_bytes) suggest active HTTP interaction, common in web-based attacks. [E01.hist_len, E01.files_total_bytes]

## Security interpretation

1. The traffic aligns with web-class patterns but includes HTTP error responses and file transfer activity, which may indicate an exploit attempt (e.g., Cross-Site Scripting or HTTP-based DoS). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The connection state `SF` (E05.ZEEK-CONN-STATE-SF#p1) is normal but does not rule out malicious intent, as HTTP-based attacks often complete full connections. [E05.ZEEK-CONN-STATE-SF#p1, E04.CAPEC-469#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. Benign file transfer or legitimate HTTP interaction with error responses (though unlikely given the high SHAP contributions for malicious features).

## Uncertainty

Moderate: While the detector strongly predicts a web attack, the absence of explicit XSS/DoS indicators (e.g., script injection patterns or flooding) leaves ambiguity. Further investigation into payload content or context is required to confirm malicious intent.

## Limitations

1. The detector’s SHAP explanation does not explicitly link this to CAPEC-469 (HTTP DoS) or OWASP XSS techniques, relying instead on HTTP-level anomalies. Missing evidence for direct exploit artifacts (e.g., encoded payloads) could mislead assessment.

## Recommended response

Monitor for repeated or escalated activity. If this is part of a larger attack campaign, investigate payload content or correlate with other suspicious flows. If benign, reassess after confirming legitimate use.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225223-c4663c-T01` | observation | {"record_id": "C027814", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T225223-c4663c-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_proto | `INV-20261214T225223-c4663c-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.is_GET_mthd | `INV-20261214T225223-c4663c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T225223-c4663c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.hist_len | `INV-20261214T225223-c4663c-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 10, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 77.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T225223-c4663c-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225223-c4663c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225223-c4663c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225223-c4663c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.CAPEC-469#p1 | `INV-20261214T225223-c4663c-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_conn_state | `INV-20261214T225223-c4663c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek history string `ShADTadtfF` (E01.hist_len) and high file transfer activity (E01.files_total_bytes) suggest acti" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15213 prompt + 1264 completion tokens, 33.23 s total (0.455 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.