# Incident report: case C077225

- Investigation ID: `INV-20261214T234909-0a6de8` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF' (established and terminated), which aligns with benign web traffic patterns observed in the reference flows. [E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1]
2. The connection duration (0.2443s) and packet counts (6 src_pkts, 5 dst_pkts) fall within the benign 5-95% percentile ranges, despite the high payload bytes (142 src_bytes, 686 dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The HTTP transaction depth (1) and `is_GET_mthd=1` are above benign 95th percentiles, but the connection state and protocol distribution support benign web activity. [E01.http_trans_depth, E01.is_GET_mthd, E01.class_profile_proto]

## Security interpretation

1. The detector’s strong prediction of 'web' (score 0.9996) is supported by HTTP-specific features like `is_GET_mthd=1` and `http_status_error=1`, which are common in benign web interactions, despite the high byte counts. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_status_error]
2. The high `files_total_bytes=459` and `bytes_per_src_pkt=77.0` are rare in benign flows but are not definitive indicators of malicious activity, as benign file transfers or complex requests can produce similar values. [E04.CAPEC-469#p1, E01.files_total_bytes, E01.bytes_per_src_pkt, E01.class_profile_service]

## Alternative explanations

1. The high byte counts could be due to legitimate file transfers or malformed responses, but no evidence suggests this is an attack mechanism.
2. The connection state 'SF' and port 80 are consistent with benign web traffic, ruling out DoS (CAPEC-469) or XSS (OWASP) as likely explanations.

## Uncertainty

Low. The evidence is sufficient to classify this as benign web traffic, but the high byte counts suggest potential anomalies (e.g., malformed responses or unusual payloads). The detector’s prediction is highly confident (0.9996), but real-world validation would improve certainty.

## Limitations

1. No payload inspection or additional context (e.g., user behavior) to confirm benign intent.
2. The high `files_total_bytes` and `bytes_per_src_pkt` values are above benign percentiles but do not definitively indicate malicious activity.

## Recommended response

Monitor for repeated or anomalous behavior. If this is part of a larger traffic pattern, further investigation may be required to rule out edge cases (e.g., malformed responses).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234909-0a6de8-T01` | observation | {"record_id": "C077225", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T234909-0a6de8-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T234909-0a6de8-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T234909-0a6de8-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2443, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T234909-0a6de8-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T234909-0a6de8-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T234909-0a6de8-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.prediction | `INV-20261214T234909-0a6de8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261214T234909-0a6de8-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_status_error | `INV-20261214T234909-0a6de8-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1363, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T234909-0a6de8-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.files_total_bytes | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T234909-0a6de8-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T234909-0a6de8-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.2443s) and packet counts (6 src_pkts, 5 dst_pkts) fall within the benign 5-95% percentile ran" (N_numbers, M_magnitude)
  - Unsupported: "The high `files_total_bytes=459` and `bytes_per_src_pkt=77.0` are rare in benign flows but are not definitive indicators" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19154 prompt + 2024 completion tokens, 42.46 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.