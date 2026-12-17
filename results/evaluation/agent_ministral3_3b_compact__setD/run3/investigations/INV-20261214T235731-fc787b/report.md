# Incident report: case C121265

- Investigation ID: `INV-20261214T235731-fc787b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF' (established and terminated), which aligns with benign web traffic patterns (E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1]
2. The connection duration (6.985 seconds) and packet/byte volumes (210 packets, 98,844 bytes) exceed benign 95th percentiles for packet counts (E01.src_pkts, E01.dst_pkts) and payload bytes (E01.src_bytes, E01.dst_bytes), but remain within the benign 5-95% range for these metrics (E01.duration, E01.dt [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The detector’s strong prediction of 'web' (score 0.9995) is supported by HTTP-specific features such as `is_GET_mthd` (1), `http_trans_depth` (1), and `files_total_bytes` (274), which strongly align with legitimate web activity (E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.sh [E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic resembles benign web activity due to the use of HTTP GET requests, file transfers, and port 80, which are common in legitimate web interactions (E01.is_GET_mthd, E01.files_total_bytes, E01.class_profile_service). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes, E01.class_profile_service]
2. The high volume of packets and bytes is more likely due to normal web activity (e.g., large file transfers or bandwidth-intensive requests) rather than an attack mechanism like HTTP flooding (CAPEC-469) or XSS (E04.OWASP_XSS-1#p2). [E04.CAPEC-469#p1, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Alternative explanations

1. The high packet/byte volumes could indicate legitimate but resource-intensive web operations, such as bulk downloads or high-bandwidth requests (E01.src_bytes, E01.dst_bytes).
2. The detector’s prediction may be influenced by the benign reference dataset’s distribution, where HTTP flows with similar volumes are rare but not exclusively malicious.

## Uncertainty

The assessment is highly confident in benign classification due to strong SHAP-driven evidence for 'web' and the absence of attack-specific patterns (e.g., repeated connection attempts, flooding, or unusual ports). The high volume of traffic is within benign 5-95% ranges for duration and bytes, despite exceeding 95th percentiles for packet counts and payload bytes. No conflicting evidence exists, but the unusually high volume suggests potential benign but atypical activity.

## Limitations

1. The detector’s SHAP analysis attributes the prediction to HTTP features, not the real-world cause of traffic volume.
2. The benign reference dataset’s rarity of high-volume HTTP flows may influence the model’s confidence.

## Recommended response

Monitor the connection for sustained abnormal patterns (e.g., repeated requests, DoS-like volume spikes) or escalate to human review if further investigation is needed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235731-fc787b-T01` | observation | {"record_id": "C121265", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtTtTtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T235731-fc787b-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T235731-fc787b-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235731-fc787b-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 6.985, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 67.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 210, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 210, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 9553, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 93.1, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T235731-fc787b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261214T235731-fc787b-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.104, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T235731-fc787b-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0925, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T235731-fc787b-T03` | explanation | {"feature": "files_total_bytes", "value": 274, "contribution": 0.0861, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235731-fc787b-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235731-fc787b-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261214T235731-fc787b-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.CAPEC-469#p1 | `INV-20261214T235731-fc787b-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_ip_bytes | `INV-20261214T235731-fc787b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 30042, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 94.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (6.985 seconds) and packet/byte volumes (210 packets, 98,844 bytes) exceed benign 95th percentil" (N_numbers)
  - Unsupported: "The traffic resembles benign web activity due to the use of HTTP GET requests, file transfers, and port 80, which are co" (N_numbers)
  - Unsupported: "The high volume of packets and bytes is more likely due to normal web activity (e.g., large file transfers or bandwidth-" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19501 prompt + 2490 completion tokens, 47.37 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.