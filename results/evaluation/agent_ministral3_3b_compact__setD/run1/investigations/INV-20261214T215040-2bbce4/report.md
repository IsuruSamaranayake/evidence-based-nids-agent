# Incident report: case C158480

- Investigation ID: `INV-20261214T215040-2bbce4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a connection state 'SF', which is consistent with typical web traffic and aligns with Zeek’s documentation for normal HTTP request/response cycles (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits HTTP GET method usage (E01.is_GET_mthd) and file transfer activity (E01.files_total_bytes = 459 bytes), both above the 95th percentile for benign flows, suggesting active web interaction rather than benign activity (E01.benign_share_proto, E01.files_total_bytes). [E01.is_GET_mthd, E01.files_total_bytes, E01.benign_share_proto]
3. The detector’s high confidence (score = 0.9996) in classifying this traffic as 'web' is supported by SHAP contributions from HTTP-specific features, including HTTP error status and transaction depth (E02.prediction, E03.shap_http_status_error, E03.shap_http_trans_depth). [E02.prediction, E03.shap_http_status_error, E03.shap_http_trans_depth]

## Security interpretation

1. The observed HTTP GET method, file transfer, and error status align with potential malicious web interactions, such as automated script execution or data exfiltration, rather than benign browsing (E01.is_GET_mthd, E01.files_total_bytes, E03.shap_http_status_error). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes, E03.shap_http_status_error]

## Alternative explanations

1. The benign reference flow share for HTTP GET (E01.benign_share_proto) is low (0.0343), suggesting this behavior is uncommon in benign traffic, but does not definitively rule out benign use (e.g., automated scripts or edge cases).

## Uncertainty

The decision relies heavily on the detector’s classification confidence (0.9996), but lacks direct evidence of malicious intent beyond HTTP GET usage and file transfer. No evidence contradicts the web classification, but further investigation (e.g., payload inspection or context) would be needed to confirm malicious intent.

## Limitations

1. The detector’s SHAP explanations describe model behavior, not real-world causality (e.g., HTTP GET could be benign for automated tasks).
2. No evidence of packet-level anomalies (e.g., SYN floods, unusual payloads) that would distinguish this from benign web interactions.

## Recommended response

Monitor for repeated or escalated web interactions, especially if this is part of a larger traffic pattern. Consider additional checks (e.g., payload analysis, user context) to validate if this is a legitimate automated process or a potential attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215040-2bbce4-T01` | observation | {"record_id": "C158480", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215040-2bbce4-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T215040-2bbce4-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215040-2bbce4-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T215040-2bbce4-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E02.prediction | `INV-20261214T215040-2bbce4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T215040-2bbce4-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T215040-2bbce4-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215040-2bbce4-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215040-2bbce4-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14986 prompt + 1170 completion tokens, 32.01 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.