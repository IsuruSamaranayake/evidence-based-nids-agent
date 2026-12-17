# Incident report: case C165171

- Investigation ID: `INV-20261214T215546-1fc129` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a share of 0.0343 in benign reference flows (E01.benign_share_service). [E01.benign_share_service]
2. The connection state is 'SF' (established and terminated normally), which occurs in 0.7175 of benign flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. The detector’s SHAP analysis highlights HTTP-specific features (e.g., `is_GET_mthd=1`, `http_status_error=1`, `files_total_bytes=459`) above benign 95th percentiles, contributing to a web-class prediction of 0.9996 (E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_tot [E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic appears benign in terms of connection volume and timing, but the detector’s SHAP suggests it is classified as 'web' due to HTTP-specific features (e.g., GET requests, error responses, and file transfers) that are atypical in benign flows (E01.is_GET_mthd, E01.http_status_error, E01.files [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The connection’s Zeek history (`ShADTadtfF`) indicates an HTTP request/response exchange, consistent with web traffic but not necessarily malicious (E01.history_flags). [E05.ZEEK-CONN-STATE-SF#p1, E01.history_flags]

## Alternative explanations

1. The detector may flag benign HTTP traffic with error responses or file transfers if the training data lacks such cases, leading to a false-positive classification (E01.class_profile_web).

## Uncertainty

The decision is uncertain because the detector’s SHAP explanation suggests web activity but does not explicitly confirm malicious intent (e.g., XSS or DoS). The traffic’s benign volume and timing conflict with typical attack patterns (e.g., flooding or repeated probes). Additional context (e.g., payload inspection or user behavior) would improve confidence.

## Limitations

1. The detector’s classification relies on HTTP-specific features, which may not distinguish malicious from benign traffic (e.g., legitimate error responses or file transfers).

## Recommended response

Investigate further with payload inspection or user context to confirm benign intent. Monitor for repeated or anomalous HTTP activity to rule out potential misclassification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T215546-1fc129-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T215546-1fc129-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E02.prediction | `INV-20261214T215546-1fc129-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261214T215546-1fc129-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_status_error | `INV-20261214T215546-1fc129-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1295, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T215546-1fc129-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215546-1fc129-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215546-1fc129-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T215546-1fc129-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T215546-1fc129-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215546-1fc129-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215546-1fc129-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.history_flags | `INV-20261214T215546-1fc129-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15267 prompt + 1373 completion tokens, 34.21 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.