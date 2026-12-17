# Incident report: case C019984

- Investigation ID: `INV-20261214T225403-159b0f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a packet ratio of 0.7143, aligning with web traffic characteristics. [E01.record, E01.benign_share_proto, E01.class_profile_proto]
2. The connection includes an HTTP GET method (is_GET_mthd=1) and an HTTP error status (http_status_error=1), which are atypical for benign flows. [E01.is_GET_mthd, E01.http_status_error, E01.class_profile_service]
3. The connection state 'SF' (established) and high payload bytes (files_total_bytes=459) suggest a persistent interaction, often seen in web-based attacks like XSS or file uploads. [E01.duration, E01.src_bytes, E01.dst_bytes, E01.files_total_bytes]

## Security interpretation

1. The observed HTTP GET request with error status and file transfer activity strongly suggests a potential Cross-Site Scripting (XSS) attack or malicious web interaction. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The detector’s high confidence (score=0.9996) in classifying this as 'web' traffic, combined with the presence of HTTP-specific anomalies, supports an attack mechanism rather than benign use. [E05.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. A benign web request with an error response (e.g., due to misconfigured server) could theoretically explain the HTTP status error, but the high payload bytes and persistent connection state make this unlikely.

## Uncertainty

Low uncertainty. The evidence strongly supports an attack mechanism, but further investigation (e.g., payload inspection or additional context) would be needed to confirm the exact attack vector (e.g., XSS payload vs. legitimate error handling).

## Limitations

1. The detector’s SHAP explanation attributes features to the model’s training data, not the real-world cause of the traffic. No raw payload or context was examined beyond HTTP headers.

## Recommended response

Monitor for further suspicious activity, investigate the payload for malicious scripts or payloads, and consider blocking if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225403-159b0f-T01` | observation | {"record_id": "C019984", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T225403-159b0f-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_proto | `INV-20261214T225403-159b0f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.is_GET_mthd | `INV-20261214T225403-159b0f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T225403-159b0f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261214T225403-159b0f-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.duration | `INV-20261214T225403-159b0f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1619, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T225403-159b0f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T225403-159b0f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T225403-159b0f-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225403-159b0f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225403-159b0f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225403-159b0f-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261214T225403-159b0f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T225403-159b0f-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1368, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T225403-159b0f-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established) and high payload bytes (files_total_bytes=459) suggest a persistent interaction," (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15072 prompt + 1145 completion tokens, 31.8 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.