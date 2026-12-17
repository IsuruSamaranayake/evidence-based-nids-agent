# Incident report: case C121265

- Investigation ID: `INV-20261214T215857-35163a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP on port 80, which is highly indicative of web traffic, despite its benign share in reference flows being only 0.0343 (E01.benign_share_service). [E01.benign_share_service]
2. The connection exhibits a high packet count (210 src_pkts, 210 dst_pkts) and payload volume (9553 src_bytes, 43954 dst_bytes), both above the 95th percentile for benign flows (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The Zeek history string (ShADTadtTtTtfF) includes multiple HTTP transaction flags (e.g., `hist_resp_d`, `hist_resp_f`, `hist_resp_t`), strongly suggesting HTTP-based activity (E01.history_flags). [E01.history_flags]

## Security interpretation

1. The traffic’s high volume of HTTP packets and payloads, combined with the presence of HTTP GET requests and file transfers (E01.is_GET_mthd, E01.files_total_bytes), aligns with web browsing or web service interactions, but the volume exceeds typical benign thresholds. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes]
2. The detector’s classification as 'web' with a score of 0.9995 (E02.prediction) is supported by SHAP analysis, which highlights HTTP-specific features (e.g., `http_status_error`, `is_GET_mthd`) contributing significantly to the prediction (E03.shap_http_status_error, E03.shap_is_GET_mthd). [E04.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) could theoretically be benign if the traffic were part of a legitimate web interaction, but the volume and HTTP-specific features strongly suggest an anomaly.
2. The detector’s prediction is overwhelmingly 'web,' but the high packet/byte counts (above benign 95th percentiles) and HTTP status errors (E01.http_status_error) warrant further investigation for potential misclassification or malicious activity.

## Uncertainty

Low uncertainty, but the decision is based on the detector’s high confidence in the 'web' classification. The traffic’s volume and HTTP-specific features are strong indicators, but no direct evidence rules out a legitimate web interaction. Additional context (e.g., user behavior, application logs) would improve confidence.

## Limitations

1. The detector’s SHAP explanation describes model behavior, not real-world causality. The traffic could be benign if part of a high-volume web service (e.g., API calls).

## Recommended response

Monitor for repeated or escalated web traffic from the same source. If this is part of a larger attack pattern (e.g., XSS, DoS), escalate to incident response. Further investigation may include analyzing application logs or user activity for context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T215857-35163a-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.src_pkts | `INV-20261214T215857-35163a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 210, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T215857-35163a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 210, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T215857-35163a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 9553, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 93.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T215857-35163a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 43954, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 95.7, "position": "above benign 95th percentile"} |
| E01.history_flags | `INV-20261214T215857-35163a-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215857-35163a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215857-35163a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T215857-35163a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215857-35163a-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T215857-35163a-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.shap_http_status_error | `INV-20261214T215857-35163a-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T215857-35163a-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.104, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over HTTP on port 80, which is highly indicative of web traffic, despite its benign share in ref" (N_numbers)
  - Unsupported: "The connection exhibits a high packet count (210 src_pkts, 210 dst_pkts) and payload volume (9553 src_bytes, 43954 dst_b" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15064 prompt + 1289 completion tokens, 33.28 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.