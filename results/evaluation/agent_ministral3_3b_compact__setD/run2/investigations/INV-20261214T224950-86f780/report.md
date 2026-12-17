# Incident report: case C031142

- Investigation ID: `INV-20261214T224950-86f780` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state of "SF", which aligns with typical web traffic patterns (E01.record, E01.benign_share_proto, E01.benign_share_conn_state). [E01.record, E01.benign_share_proto, E01.benign_share_conn_state]
2. The connection exhibits HTTP GET method usage (E01.is_GET_mthd) and HTTP status errors (E01.http_status_error), both of which are above the benign 95th percentile and strongly support a web-related attack (E01.class_profile_service, E02.score_web). [E01.is_GET_mthd, E01.http_status_error, E01.class_profile_service, E02.score_web]

## Security interpretation

1. The observed HTTP GET method, status errors, and file transfer activity (459 bytes, E01.files_total_bytes) are consistent with potential web-based attacks such as Cross-Site Scripting (XSS) or HTTP-based Denial of Service (DoS) (E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1). [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.files_total_bytes, E01.http_status_error]
2. The detector’s SHAP analysis (E03.explanation) highlights that HTTP-specific features like `is_GET_mthd`, `http_status_error`, and `files_total_bytes` strongly contribute to classifying this traffic as web-based, despite benign traffic rarely exhibiting such activity (E01.class_profile_proto, E01.ht [E04.OWASP_XSS-1#p3, E03.explanation, E01.class_profile_proto, E01.files_total_bytes]

## Alternative explanations

1. The benign 5-95% percentile ranges for `src_bytes` and `dst_bytes` (E01.src_bytes, E01.dst_bytes) are wide, allowing for benign activity with similar metrics, but the detector’s high confidence (0.9996) and SHAP contributions strongly favor a web attack over benign use.
2. The connection’s benign packet counts (E01.src_pkts, E01.dst_pkts) and duration (E01.duration) do not conflict with the web classification, but the presence of HTTP errors and file transfers remains anomalous for benign traffic.

## Uncertainty

The assessment is highly confident (detector score 0.9996) but relies on SHAP-based attribution, which describes model behavior rather than real-world causality. Missing evidence includes the absence of authentication or multi-packet attack patterns, which could further validate benign intent. The detector’s prediction is strong, but the observed HTTP errors and file transfers suggest an attack mechanism rather than benign activity.

## Limitations

1. No direct evidence of authentication or multi-packet attack patterns (e.g., SYN floods, repeated probes).
2. SHAP explanations describe model behavior, not the actual attack mechanism.

## Recommended response

Investigate further to confirm the presence of malicious payloads or server-side errors (e.g., XSS payloads, DoS payloads). Monitor for repeated or escalated activity to rule out benign retries or legitimate file transfers.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T224950-86f780-T01` | observation | {"record_id": "C031142", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T224950-86f780-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_conn_state | `INV-20261214T224950-86f780-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.is_GET_mthd | `INV-20261214T224950-86f780-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T224950-86f780-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261214T224950-86f780-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E02.score_web | `INV-20261214T224950-86f780-T02` | prediction | {"class": "web", "score": 0.9996} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T224950-86f780-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261214T224950-86f780-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.files_total_bytes | `INV-20261214T224950-86f780-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p3 | `INV-20261214T224950-86f780-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.explanation | `INV-20261214T224950-86f780-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.class_profile_proto | `INV-20261214T224950-86f780-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15126 prompt + 1322 completion tokens, 33.6 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.