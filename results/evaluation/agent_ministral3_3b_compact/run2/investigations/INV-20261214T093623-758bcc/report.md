# Incident report: case C114204

- Investigation ID: `INV-20261214T093623-758bcc` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF', which aligns with benign HTTP traffic patterns (E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow exhibits HTTP GET method usage (E01.is_GET_mthd) and file transfer activity (E01.files_total_bytes = 459), both of which are common in benign web interactions and exceed benign 95th percentiles (E01.is_GET_mthd, E01.files_total_bytes). [E01.is_GET_mthd, E01.files_total_bytes]

## Security interpretation

1. The traffic’s benign statistical properties (e.g., packet/byte ratios, duration) and connection state suggest normal HTTP activity rather than an attack (E01.duration, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src). [E04.CAPEC-469#p1, E01.duration, E01.src_pkts, E01.dst_pkts]
2. While the detector predicts 'web' with high confidence (E02.prediction, E03.explanation), the absence of malicious payloads or flooding patterns (e.g., no script injection, no CAPEC-469-like DoS indicators) supports benign classification. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.prediction, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Alternative explanations

1. The high SHAP contributions for HTTP GET and file transfer features (E03.shap_is_GET_mthd, E03.shap_files_total_bytes) could reflect benign user activity, but the detector’s strong 'web' prediction may misclassify low-risk benign flows.
2. CAPEC-469 (HTTP DoS) requires sustained flooding, but this flow’s low packet count (E01.src_pkts = 12) and benign percentile alignment (E01.src_pkts, E01.dst_pkts) contradict typical DoS indicators.

## Uncertainty

Conflicting evidence exists: the detector’s high 'web' prediction (E02.prediction) aligns with benign HTTP activity (E01.is_GET_mthd, E01.files_total_bytes), but the absence of malicious patterns (e.g., script injection, flooding) raises uncertainty. A human review is recommended to resolve ambiguity.

## Limitations

1. No direct evidence of malicious payloads or attack signatures (e.g., XSS, DoS payloads).
2. Detector’s 'web' prediction may overclassify benign flows with HTTP GET/file transfer activity.

## Recommended response

Monitor the flow for anomalous behavior (e.g., repeated requests, unusual payloads) or escalate to human review if further investigation is warranted.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093623-758bcc-T01` | observation | {"record_id": "C114204", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T093623-758bcc-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T093623-758bcc-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T093623-758bcc-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T093623-758bcc-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T093623-758bcc-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T093623-758bcc-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.duration | `INV-20261214T093623-758bcc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1542, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T093623-758bcc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T093623-758bcc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T093623-758bcc-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T093623-758bcc-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.prediction | `INV-20261214T093623-758bcc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261214T093623-758bcc-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T093623-758bcc-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "While the detector predicts 'web' with high confidence (E02.prediction, E03.explanation), the absence of malicious paylo" (K_knowledge, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15007 prompt + 1187 completion tokens, 32.13 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.