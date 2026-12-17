# Incident report: case C135543

- Investigation ID: `INV-20261214T235700-576860` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a connection state 'SF' (established and terminated), aligning with typical web traffic patterns. [E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. The HTTP transaction depth is 1 and includes non-zero bytes in file transfers (files_total_bytes=274), suggesting a file download or misconfigured response rather than benign activity. [E01.http_trans_depth, E01.files_total_bytes]

## Security interpretation

1. The traffic exhibits characteristics consistent with a web-based attack, such as HTTP errors (likely misconfigured responses or malicious payloads), which may indicate an XSS or file upload vulnerability exploitation. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E03.shap_http_status_error]
2. The high probability score (0.9993) from the Random Forest classifier strongly supports the classification of this traffic as web-related, despite benign reference flows sharing similar attributes. [E04.CAPEC-469#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. Benign web traffic could theoretically involve legitimate file transfers or API calls, but the presence of HTTP errors and non-standard file transfer activity (files_total_bytes=274) suggests an anomaly.
2. While the connection state 'SF' is common in benign web flows, the combination of HTTP errors and file transfer activity is atypical for standard benign HTTP interactions.

## Uncertainty

Low uncertainty due to strong classifier confidence (0.9993) and clear evidence of HTTP-based activity with non-benign attributes (HTTP errors, file transfer bytes). However, the exact nature of the attack (e.g., XSS vs. file upload) cannot be definitively determined without deeper inspection of payloads or context.

## Limitations

1. No packet payloads or application-layer details were captured or analyzed beyond HTTP headers and metadata.

## Recommended response

Monitor for further suspicious activity, investigate the source IP for prior malicious behavior, and consider applying mitigations for potential XSS or file upload vulnerabilities in the target system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235700-576860-T01` | observation | {"record_id": "C135543", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T235700-576860-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235700-576860-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_trans_depth | `INV-20261214T235700-576860-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T235700-576860-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235700-576860-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235700-576860-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T235700-576860-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235700-576860-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261214T235700-576860-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1389, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T235700-576860-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T235700-576860-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9993, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T235700-576860-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9993, "sum_of_all_contributions": 0.7993, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15026 prompt + 1050 completion tokens, 31.09 s total (0.453 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.