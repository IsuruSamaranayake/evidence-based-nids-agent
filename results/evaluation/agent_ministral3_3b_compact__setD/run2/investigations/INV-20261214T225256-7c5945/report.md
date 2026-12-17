# Incident report: case C004394

- Investigation ID: `INV-20261214T225256-7c5945` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF' (normal HTTP connection initiation), aligning with the web class profile (E01.class_profile_service, E01.class_profile_conn_state). [E01.class_profile_service, E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
2. The presence of HTTP error status (E01.http_status_error) and file transfer activity (459 bytes in E01.files_total_bytes) suggests a non-benign interaction, such as a web request with an error response or a file download. [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The traffic pattern is consistent with a web-related attack, such as a Cross-Site Scripting (XSS) attempt or a file transfer exploit, given the high SHAP contributions for HTTP error status and file transfer features (E03.shap_http_status_error, E03.shap_files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_files_total_bytes]
2. The detector’s high confidence (0.9996) in classifying this flow as 'web' despite benign HTTP flows being rare (0.0343 share) suggests a likely malicious interaction, though benign web traffic with error responses or file transfers is possible. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.prediction, E01.class_profile_service]

## Alternative explanations

1. Benign web traffic with an error response or file transfer (e.g., a legitimate download with an unexpected HTTP error).

## Uncertainty

The uncertainty lies in distinguishing between a malicious web interaction (e.g., XSS or file transfer exploit) and a benign one with anomalous behavior (e.g., an error response or file transfer). While the detector’s prediction is strong, the absence of repeated connection attempts or sustained flooding (which would better fit a flood attack) reduces confidence in a purely malicious intent. Additional context or deeper inspection of payloads would improve certainty.

## Limitations

1. The decision relies on SHAP-based feature attribution, which describes model behavior rather than real-world causality. No payload inspection or deeper protocol analysis was performed.

## Recommended response

Monitor the connection for further anomalous activity, especially if the error status or file transfer is unexpected. Consider isolating the source IP or blocking if repeated suspicious interactions are detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T225256-7c5945-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T225256-7c5945-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225256-7c5945-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_status_error | `INV-20261214T225256-7c5945-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T225256-7c5945-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225256-7c5945-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225256-7c5945-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261214T225256-7c5945-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1302, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T225256-7c5945-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E02.prediction | `INV-20261214T225256-7c5945-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15148 prompt + 1174 completion tokens, 32.23 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.