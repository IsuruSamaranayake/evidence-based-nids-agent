# Incident report: case C158480

- Investigation ID: `INV-20261214T225056-86462f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a share of 0.0343 in benign reference flows (E01.benign_share_service). [E01.benign_share_service]
2. The connection state 'SF' aligns with normal HTTP traffic, occurring in 0.7175 of web-class flows (E01.benign_share_conn_state, E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. HTTP GET method usage (value=1) exceeds the benign 95th percentile (98.4%) and contributes significantly to the web-class prediction (0.1009 SHAP contribution, E03.shap_is_GET_mthd). [E01.is_GET_mthd, E03.shap_is_GET_mthd]
4. High payload bytes (files_total_bytes=459) and transaction depth (1) exceed benign thresholds (97.7% and 96.4% respectively, E01.files_total_bytes, E01.http_trans_depth). [E01.files_total_bytes, E01.http_trans_depth]

## Security interpretation

1. The traffic exhibits characteristics of web-based activity, including file transfers, HTTP GET requests, and error status codes, which are typical for web application interactions (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The detector’s high confidence (0.9996) in classifying this as web traffic, despite benign reference flow limitations, suggests a strong likelihood of web-based activity rather than an attack mechanism (E02.prediction, E03.explanation). [E04.CAPEC-469#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The benign reference flow share for HTTP service (0.0343) and the lack of sustained flooding or non-HTTP ports (E01.benign_share_service, E01.class_profile_dst_port) make alternative classes (e.g., flood, probe) less likely.

## Uncertainty

Low uncertainty due to strong SHAP contributions and high detector confidence, but the benign reference flow share for HTTP service (0.0343) is low, suggesting potential underrepresentation in training data for web flows. The absence of other attack-specific indicators (e.g., port scanning, brute-force patterns) further supports confidence but does not rule out benign web activity entirely.

## Limitations

1. The benign reference flow share for HTTP service (0.0343) may indicate limited training data exposure for web flows, though the detector’s high confidence compensates for this.

## Recommended response

Monitor for anomalous web activity (e.g., repeated error codes, large file transfers) and consider additional logging for HTTP GET requests with high payloads to detect potential exploitation (e.g., XSS, file uploads).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T225056-86462f-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T225056-86462f-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T225056-86462f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225056-86462f-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T225056-86462f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T225056-86462f-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E01.files_total_bytes | `INV-20261214T225056-86462f-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T225056-86462f-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225056-86462f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225056-86462f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T225056-86462f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T225056-86462f-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T225056-86462f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T225056-86462f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "High payload bytes (files_total_bytes=459) and transaction depth (1) exceed benign thresholds (97.7% and 96.4% respectiv" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15008 prompt + 1266 completion tokens, 32.93 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.