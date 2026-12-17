# Incident report: case C067049

- Investigation ID: `INV-20261214T235214-eb2895` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a normal state 'SF' (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits HTTP GET method usage (E01.is_GET_mthd) and HTTP error status (E01.http_status_error), both above benign 95th percentiles, indicating anomalous web interaction. [E01.is_GET_mthd, E01.http_status_error]
3. The detector’s SHAP analysis highlights HTTP-specific features (e.g., `is_GET_mthd`, `http_status_error`, `files_total_bytes`) as dominant contributors to the 'web' classification (E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_total_bytes). [E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic aligns with potential web-based attack mechanisms, such as Cross-Site Scripting (XSS) or misconfigured web service interactions, given HTTP GET, error status, and file transfer activity (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The high detector score (0.9996) for 'web' class, despite benign percentile ranges for most metrics, suggests the traffic deviates from typical benign HTTP flows, warranting investigation for malicious intent. [E04.CAPEC-469#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The benign percentile ranges for packet counts, duration, and IP bytes do not fully exclude benign activity, but the HTTP-specific anomalies (GET, error status, file transfer) strongly favor an attack mechanism.

## Uncertainty

Low uncertainty due to clear detector prediction and strong SHAP-based feature contributions. However, the absence of explicit payload inspection or deeper packet analysis prevents confirmation of the attack’s specific nature (e.g., XSS payload vs. API abuse).

## Limitations

1. No direct evidence of malicious payloads or exploit chains (e.g., OWASP XSS payloads) was observed in the raw traffic. The detector’s classification relies on HTTP metadata rather than payload analysis.

## Recommended response

Further investigation via payload inspection or correlation with other security tools (e.g., SIEM, IDS/IPS) to confirm the attack’s intent (e.g., XSS, API abuse). Monitor for follow-up activity (e.g., repeated requests, lateral movement).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235214-eb2895-T01` | observation | {"record_id": "C067049", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235214-eb2895-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T235214-eb2895-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235214-eb2895-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T235214-eb2895-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_status_error | `INV-20261214T235214-eb2895-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1284, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T235214-eb2895-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235214-eb2895-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235214-eb2895-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.files_total_bytes | `INV-20261214T235214-eb2895-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T235214-eb2895-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T235214-eb2895-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15181 prompt + 1309 completion tokens, 33.55 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.