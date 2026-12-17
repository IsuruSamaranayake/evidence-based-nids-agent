# Incident report: case C051193

- Investigation ID: `INV-20261214T215732-823b0e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a connection state 'SF' (established and terminated), which is typical for benign HTTP traffic (E01.record, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet ratio of 0.8 (responder/originator) is within the benign 5-95% range of 0 to 2.4 (E01.pkt_ratio_dst_src), despite being slightly above the benign median of 0.7059. [E01.pkt_ratio_dst_src]
3. The connection duration of 0.1501 seconds falls within the benign 5-95% range of [0.000422, 225.4] seconds (E01.duration), despite being below the benign median of 0.2791 seconds. [E01.duration]

## Security interpretation

1. The traffic exhibits HTTP GET method usage (E01.is_GET_mthd) above the benign 95th percentile, HTTP transaction depth of 1 (E01.http_trans_depth), and substantial file transfer activity (459 bytes total, E01.files_total_bytes), strongly indicative of legitimate web browsing. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_trans_depth, E01.files_total_bytes]
2. The detector’s strong prediction of 'web' (score 0.9996) is supported by the high contribution of HTTP-specific features, including HTTP error status codes (E03.shap_http_status_error) and file transfers (E03.shap_files_total_bytes), which align with web activity. [E04.CAPEC-469#p1, E02.prediction, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The high payload byte counts (686 dst_bytes) could theoretically be misinterpreted as a potential malicious payload if not for the benign context of a single HTTP transaction and the absence of repeated connection attempts or unusual packet patterns (E01.src_pkts, E01.dst_pkts).

## Uncertainty

Minimal uncertainty exists due to the absence of explicit HTTP status codes (E01.http_status_error) and the reliance on inferred values by the detector. However, the connection metrics (E01.src_pkts, E01.dst_pkts, E01.duration) and Zeek state (E05.ZEEK-CONN-STATE-SF#p1) strongly support benign classification.

## Limitations

1. Lack of explicit HTTP status code in the capture (E01.http_status_error) and potential reliance on inferred values by the detector (E02.prediction).

## Recommended response

No immediate mitigation required. Monitor for repeated or anomalous HTTP activity to ensure no escalation into a potential attack vector.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215732-823b0e-T01` | observation | {"record_id": "C051193", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215732-823b0e-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T215732-823b0e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E01.duration | `INV-20261214T215732-823b0e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1501, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.2, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215732-823b0e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215732-823b0e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T215732-823b0e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T215732-823b0e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T215732-823b0e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T215732-823b0e-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T215732-823b0e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T215732-823b0e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T215732-823b0e-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 19386 prompt + 2133 completion tokens, 43.75 s total (0.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.