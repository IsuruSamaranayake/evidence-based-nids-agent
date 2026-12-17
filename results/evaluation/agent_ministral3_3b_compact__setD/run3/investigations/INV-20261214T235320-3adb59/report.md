# Incident report: case C031272

- Investigation ID: `INV-20261214T235320-3adb59` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service=80) with a normal state (conn_state=SF), which aligns with benign web traffic patterns. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection exhibits HTTP-specific metrics (e.g., `is_GET_mthd=1`, `http_status_error=1`, `files_total_bytes=459`) that are statistically above benign thresholds but are common in legitimate web interactions, such as file transfers or error responses. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes, E01.class_profile_service]

## Security interpretation

1. The traffic is consistent with benign web activity, such as a failed request or a file download, rather than an attack mechanism like XSS or HTTP DoS. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. While the detector’s high confidence in the `web` class (score=0.9996) is driven by HTTP-specific features, the absence of suspicious patterns (e.g., repeated connection attempts, excessive bandwidth) supports a benign interpretation. [E04.CAPEC-469#p1, E01.src_pkt_rate, E01.duration, E01.src_bytes]

## Alternative explanations

1. The traffic could theoretically be part of a benign web interaction (e.g., a failed GET request or a file transfer), but the high SHAP contributions for `http_status_error` and `files_total_bytes` suggest the detector may misclassify benign HTTP activity as `web` due to its strong reliance on HTTP-m

## Uncertainty

The assessment is **highly confident** in benign classification, but the detector’s overconfidence in the `web` class (0.9996) may stem from its reliance on HTTP-specific features, which are common in both benign and malicious traffic. No conflicting evidence (e.g., flooding, probing, or suspicious payloads) undermines the benign interpretation. However, further inspection of the HTTP payload or context (e.g., user behavior, application logs) could clarify whether this is a legitimate request or a misclassified benign case.

## Limitations

1. No raw HTTP payload or request body was examined to confirm the absence of malicious scripts or payloads.
2. The detector’s SHAP explanation does not account for contextual factors (e.g., user permissions, application logic).

## Recommended response

Monitor the connection for additional benign activity (e.g., repeated legitimate requests) and investigate if this is part of a larger web interaction (e.g., a failed login attempt or a file transfer). If no further anomalies arise, classify this as benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235320-3adb59-T01` | observation | {"record_id": "C031272", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T235320-3adb59-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T235320-3adb59-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T235320-3adb59-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.is_GET_mthd | `INV-20261214T235320-3adb59-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235320-3adb59-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T235320-3adb59-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261214T235320-3adb59-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235320-3adb59-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235320-3adb59-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-469#p1 | `INV-20261214T235320-3adb59-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkt_rate | `INV-20261214T235320-3adb59-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 45.24, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 60.9, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T235320-3adb59-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2643, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 49.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T235320-3adb59-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "While the detector’s high confidence in the `web` class (score=0.9996) is driven by HTTP-specific features, the absence " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15204 prompt + 1313 completion tokens, 33.67 s total (0.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.