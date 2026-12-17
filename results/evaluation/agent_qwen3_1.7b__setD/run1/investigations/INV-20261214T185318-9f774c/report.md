# Incident report: case C132805

- Investigation ID: `INV-20261214T185318-9f774c` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with web traffic, including HTTP GET methods, HTTP status errors, and file transfers, which are typical in web applications. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The connection state is 'SF' (Established), and the traffic shows normal packet and byte counts within the benign reference range. [E01.benign_share_conn_state, E01.duration, E01.src_pkts, E01.dst_pkts]
3. The SHAP model assigns high probability to the 'web' class, with features like `http_status_error`, `is_GET_mthd`, and `files_total_bytes` strongly supporting the classification. [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with benign web traffic, but the high confidence score from the detector suggests potential malicious intent. [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E02.prediction, E03.explanation]
2. The presence of HTTP status errors and file transfers, along with the high model confidence, may indicate an attack, but further analysis is required to confirm. [E04.OWASP_XSS-1#p3, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request with normal behavior, but the high model confidence and specific features suggest potential malicious intent.

## Uncertainty

The evidence is sufficient to support the classification as 'web' with high confidence, but it is not conclusive whether the traffic is malicious. The connection state and traffic patterns are normal, and there is no clear indication of an attack mechanism that requires additional elements not observed. The evidence is consistent with benign web traffic but does not rule out the possibility of an attack.

## Limitations

1. The evidence is insufficient to definitively determine if the case is an attack.
2. The SHAP model's confidence is high, but the evidence does not conclusively show malicious intent.

## Recommended response

Further analysis is required to confirm whether the traffic is malicious. The high confidence score from the detector suggests potential malicious intent, but additional evidence is needed to determine the exact nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261214T185318-9f774c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T185318-9f774c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T185318-9f774c-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261214T185318-9f774c-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T185318-9f774c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1444, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T185318-9f774c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T185318-9f774c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E02.score_web | `INV-20261214T185318-9f774c-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T185318-9f774c-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1323, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T185318-9f774c-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1019, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T185318-9f774c-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T185318-9f774c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261214T185318-9f774c-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T185318-9f774c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T185318-9f774c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E04.OWASP_XSS-1#p3 | `INV-20261214T185318-9f774c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T185318-9f774c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21300 prompt + 1113 completion tokens, 30.4 s total (0.859 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.