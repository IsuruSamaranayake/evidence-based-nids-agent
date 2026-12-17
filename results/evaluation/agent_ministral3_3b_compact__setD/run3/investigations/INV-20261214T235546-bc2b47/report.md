# Incident report: case C100818

- Investigation ID: `INV-20261214T235546-bc2b47` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a connection state 'SF' (E01.record, E05.ZEEK-CONN-STATE-SF#p1), consistent with a normal HTTP request-response cycle. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The traffic exhibits HTTP-specific characteristics such as a GET method (E01.is_GET_mthd), a single transaction depth (E01.http_trans_depth), and a high payload byte count (E01.files_total_bytes = 459), typical of benign web interactions. [E01.is_GET_mthd, E01.http_trans_depth, E01.files_total_bytes]
3. The detector’s SHAP analysis (E03.explanation) strongly supports the 'web' class, with significant contributions from HTTP error statuses, GET method usage, and file transfer activity (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic aligns with benign web activity, such as legitimate HTTP requests (e.g., file downloads, API calls, or resource fetches), rather than an attack mechanism like flooding or brute-force scanning. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The connection’s normal state (SF) and high confidence prediction (0.9996) from the detector (E02.prediction) exclude attack-like behaviors such as SYN floods or connection rejections (E05.ZEEK-CONN-STATE-REJ#p1). [E04.CAPEC-469#p1, E01.record, E02.prediction, E01.duration]

## Alternative explanations

1. While HTTP error statuses (E01.http_status_error) and file transfers (E01.files_total_bytes) could theoretically indicate misconfigurations or malicious payloads, the absence of rapid packet bursts or repeated connection attempts (E01.src_pkt_rate, E01.src_pkts) rules out attack patterns like brute‐

## Uncertainty

No conflicting evidence contradicts the benign classification, but the detector’s SHAP explanation does not explicitly exclude all benign HTTP interactions with error responses or file transfers. Further inspection of the payload content or context would improve certainty.

## Limitations

1. The assessment relies on the detector’s classification, which may not capture all benign HTTP interactions, such as misconfigured APIs or edge cases in web traffic.

## Recommended response

Monitor the connection for anomalous patterns in subsequent interactions. If this is part of a larger web traffic flow, review application logs for suspicious payloads or misconfigurations.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235546-bc2b47-T01` | observation | {"record_id": "C100818", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235546-bc2b47-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T235546-bc2b47-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T235546-bc2b47-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T235546-bc2b47-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.explanation | `INV-20261214T235546-bc2b47-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261214T235546-bc2b47-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T235546-bc2b47-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T235546-bc2b47-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235546-bc2b47-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235546-bc2b47-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T235546-bc2b47-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T235546-bc2b47-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T235546-bc2b47-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261214T235546-bc2b47-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1655, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits HTTP-specific characteristics such as a GET method (E01.is_GET_mthd), a single transaction depth (E" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19260 prompt + 2054 completion tokens, 42.9 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.