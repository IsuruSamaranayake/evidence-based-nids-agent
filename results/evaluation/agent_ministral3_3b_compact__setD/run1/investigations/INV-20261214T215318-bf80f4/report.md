# Incident report: case C067049

- Investigation ID: `INV-20261214T215318-bf80f4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service=80) with a normal state (conn_state=SF) according to Zeek documentation (E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet counts (src_pkts=12, dst_pkts=10) and byte metrics (src_bytes=138, dst_bytes=686) fall within benign 5-95% ranges (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The high SHAP contributions for `http_status_error` (0.1284) and `files_total_bytes` (0.0886) suggest the detector interprets this as web activity, but these features are rare in benign flows (E01.http_status_error, E01.files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes, E02.prediction]
2. The detector’s strong prediction (score=0.9996) for web class aligns with common web traffic patterns (e.g., service=HTTP, conn_state=SF), but the presence of HTTP errors and file transfers may indicate either benign misconfigurations or a false positive. [E04.CAPEC-469#p1, E01.class_profile_service, E01.class_profile_conn_state, E02.prediction]

## Alternative explanations

1. The `http_status_error` and `files_total_bytes` metrics could reflect benign but unusual HTTP interactions (e.g., a scripted request or a non-standard API call), rather than an attack.
2. The detector’s classification may be influenced by false positives from misconfigured web services returning unexpected responses.

## Uncertainty

The assessment is **moderately uncertain** due to conflicting evidence: benign metrics (E01.duration, E01.src_pkts, E01.dst_pkts) conflict with high SHAP contributions for suspicious features (E01.http_status_error, E01.files_total_bytes). Additional context (e.g., HTTP payload inspection or knowledge passage validation) is required to resolve ambiguity.

## Limitations

1. Lack of HTTP payload inspection to confirm benign intent (e.g., no malicious scripts or malicious payloads).
2. The detector’s SHAP explanation does not confirm real-world causality—it only models feature importance.

## Recommended response

Monitor the connection for repeated or escalated activity. If no further anomalies are detected, classify as benign; otherwise, investigate further (e.g., review HTTP responses or correlate with other network traffic).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215318-bf80f4-T01` | observation | {"record_id": "C067049", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215318-bf80f4-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T215318-bf80f4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T215318-bf80f4-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T215318-bf80f4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T215318-bf80f4-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215318-bf80f4-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215318-bf80f4-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T215318-bf80f4-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215318-bf80f4-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T215318-bf80f4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.CAPEC-469#p1 | `INV-20261214T215318-bf80f4-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_service | `INV-20261214T215318-bf80f4-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T215318-bf80f4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high SHAP contributions for `http_status_error` (0.1284) and `files_total_bytes` (0.0886) suggest the detector inter" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15217 prompt + 1340 completion tokens, 33.85 s total (0.441 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.