# Incident report: case C170499

- Investigation ID: `INV-20261214T093655-b19b26` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (E01.record) and exhibits a normal SF connection state (E05.ZEEK-CONN-STATE-SF#p1), aligning with benign web traffic patterns. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow includes an HTTP GET request (E01.is_GET_mthd) and an HTTP error status (E01.http_status_error), which are common in legitimate web interactions but also associated with potential web-based attacks like XSS or misconfigured requests. [E01.is_GET_mthd, E01.http_status_error]
3. The detector predicts a high probability of web activity (E02.prediction) with a score of 0.9996, supported by features like HTTP transaction depth (E01.http_trans_depth), file transfer activity (E01.files_total_bytes), and service usage (E01.class_profile_service). [E02.prediction, E01.http_trans_depth, E01.files_total_bytes, E01.class_profile_service]

## Security interpretation

1. The presence of HTTP error statuses and file transfers (E01.http_status_error, E01.files_total_bytes) suggests potential malicious payloads or resource-intensive operations, which could indicate an XSS attack or HTTP DoS (E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1). [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.http_status_error, E01.files_total_bytes]
2. The detector’s classification as 'web' (E02.prediction) is driven by HTTP-specific features, but benign use cases (e.g., misconfigured APIs, file downloads) cannot be ruled out without further context. [E04.CAPEC-469#p1, E04.CAPEC-469#p1, E02.prediction]

## Alternative explanations

1. The connection could represent a legitimate web interaction, such as a misconfigured API call or a file download with an error status, rather than an attack.
2. The high confidence score (0.9996) may stem from the detector’s focus on HTTP-specific features, but the absence of other attack indicators (e.g., flooding, brute-force) weakens the case for malicious intent.

## Uncertainty

Conflicting evidence exists: benign web traffic fits the observed flow, but HTTP error statuses and file transfers could also indicate an attack. The detector’s high confidence is misleading because benign use cases (e.g., misconfigured requests) produce similar features. Further investigation is required to determine intent.

## Limitations

1. The detector’s classification relies on HTTP-specific features, which are not exclusive to attacks (e.g., legitimate APIs may return error codes).
2. Lack of additional context (e.g., user behavior, application logs) prevents definitive attribution.

## Recommended response

Conduct manual review of the HTTP payload and application logs to determine whether the error status and file transfer were intentional (e.g., malicious payload) or incidental (e.g., misconfigured system). Monitor for repeated or escalated activity to assess long-term risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093655-b19b26-T01` | observation | {"record_id": "C170499", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T093655-b19b26-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T093655-b19b26-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T093655-b19b26-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T093655-b19b26-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_trans_depth | `INV-20261214T093655-b19b26-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T093655-b19b26-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261214T093655-b19b26-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T093655-b19b26-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261214T093655-b19b26-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts a high probability of web activity (E02.prediction) with a score of 0.9996, supported by features " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20017 prompt + 1729 completion tokens, 40.29 s total (0.693 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.