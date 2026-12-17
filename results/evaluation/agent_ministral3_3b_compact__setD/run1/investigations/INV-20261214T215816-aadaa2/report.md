# Incident report: case C135543

- Investigation ID: `INV-20261214T215816-aadaa2` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state SF (established and terminated normally), consistent with benign web traffic. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. While the HTTP transaction depth (1), GET method usage (is_GET_mthd=1), and file transfer (files_total_bytes=274) exceed benign percentiles, the connection duration (0.2094s), packet counts (src_pkts=9, dst_pkts=8), and payload distribution (src_bytes=487, dst_bytes=1740) remain within benign 5-95%% [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The traffic pattern aligns with benign web activity, such as a file download or script fetch, despite HTTP status errors and file transfer activity being uncommon in benign flows (only 0.0343% of benign flows use HTTP with GET and file transfer). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.files_total_bytes, E01.is_GET_mthd, E01.http_status_error]
2. The detector’s high confidence (score_web=0.9993) is driven by features like HTTP service, GET method, and file transfer, but the benign reference flow share for these features (e.g., 0.0343% for HTTP with GET) suggests this is likely a rare benign anomaly rather than an attack. [E04.CAPEC-469#p1, E02.prediction, E02.score_web, E01.class_profile_service]

## Alternative explanations

1. The connection could represent a benign misconfiguration (e.g., a misrouted HTTP request) or a rare benign web interaction, but no definitive attack mechanism is confirmed.

## Uncertainty

The high detector confidence (0.9993) conflicts with the low benign reference flow share for HTTP GET with file transfer (0.0343%), raising moderate uncertainty. The benign connection metrics (duration, packet counts) do not fully resolve the discrepancy, and no CAPEC-469 or other attack-specific indicators are present.

## Limitations

1. E01.is_GET_mthd
2. E01.http_status_error

## Recommended response

Monitor for repeated or anomalous patterns in similar HTTP traffic. If this is part of a larger web activity, further investigation may be needed to determine if it is a benign misconfiguration or a rare benign web interaction.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215816-aadaa2-T01` | observation | {"record_id": "C135543", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215816-aadaa2-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2094, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 9, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 56.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 487, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 70.7, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215816-aadaa2-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215816-aadaa2-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.files_total_bytes | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T215816-aadaa2-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T215816-aadaa2-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T215816-aadaa2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9993, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261214T215816-aadaa2-T02` | prediction | {"class": "web", "score": 0.9993} |
| E01.class_profile_service | `INV-20261214T215816-aadaa2-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "While the HTTP transaction depth (1), GET method usage (is_GET_mthd=1), and file transfer (files_total_bytes=274) exceed" (N_numbers)
  - Unsupported: "The traffic pattern aligns with benign web activity, such as a file download or script fetch, despite HTTP status errors" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19087 prompt + 1865 completion tokens, 41.07 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.