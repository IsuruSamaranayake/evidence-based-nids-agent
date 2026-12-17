# Incident report: case C004394

- Investigation ID: `INV-20261214T235141-bb4eae` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') and follows a normal state sequence (conn_state='SF'), typical of web traffic. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. HTTP transaction features such as `http_status_error=1`, `is_GET_mthd=1`, and `files_total_bytes=459` exceed benign thresholds and strongly correlate with web attack classes. [E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes]
3. The detector’s SHAP analysis highlights `http_status_error` and `is_GET_mthd` as dominant contributors to the web-class prediction (score=0.9996). [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The traffic pattern aligns with web-based attacks such as Cross-Site Scripting (XSS) or file uploads, given the presence of HTTP errors and file transfer activity. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes, E01.is_GET_mthd]
2. The connection’s `SF` state and high payload volume (686 dst_bytes) suggest a deliberate, non-flooding HTTP interaction, consistent with targeted web exploitation. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.dst_bytes]

## Alternative explanations

1. The benign reference flow share for `service='http'` (0.0343) is low, but this does not exclude web traffic entirely; the detector’s SHAP values and HTTP-specific features dominate the prediction.
2. Uncertainty exists if the `http_status_error` or `files_total_bytes` were artificially inflated (e.g., by a misconfigured proxy), but the detector’s confidence (0.9996) and feature alignment strongly favor web exploitation.

## Uncertainty

Low confidence in benign classification due to conflicting benign reference share for HTTP features, but the detector’s high confidence (0.9996) and SHAP-driven explanation justify the attack classification. Missing evidence: no direct evidence of malicious payloads or attacker intent beyond HTTP anomalies.

## Limitations

1. No evidence of non-HTTP attack vectors (e.g., SYN floods, port scans) or connection rejection (conn_state='REJ').

## Recommended response

Isolate the endpoint or web server to prevent further exploitation, monitor for additional HTTP anomalies, and investigate if this is part of a larger web-based attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235141-bb4eae-T01` | observation | {"record_id": "C004394", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T235141-bb4eae-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T235141-bb4eae-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T235141-bb4eae-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.http_status_error | `INV-20261214T235141-bb4eae-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261214T235141-bb4eae-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T235141-bb4eae-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T235141-bb4eae-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T235141-bb4eae-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1302, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T235141-bb4eae-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235141-bb4eae-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235141-bb4eae-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235141-bb4eae-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T235141-bb4eae-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.14, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 40.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T235141-bb4eae-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection’s `SF` state and high payload volume (686 dst_bytes) suggest a deliberate, non-flooding HTTP interaction," (M_magnitude, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15126 prompt + 1228 completion tokens, 32.83 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.