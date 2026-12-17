# Incident report: case C064660

- Investigation ID: `INV-20261214T234752-8c5ba5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state "SF", which is statistically common in benign HTTP traffic (occurs in 0.7175 of benign reference flows). [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection duration (0.2247 seconds) falls within the benign 5-95% percentile range [0.000422, 225.4], and the packet ratio (0.7692) is within benign percentiles, despite HTTP GET method usage (is_GET_mthd=1) being above the 95th percentile for benign flows. [E01.duration, E01.pkt_ratio_dst_src, E01.is_GET_mthd]
3. The connection exhibits HTTP-specific activity such as a GET request and error status (http_status_error=1), contributing to the detector’s high web-class prediction (0.9996), despite benign percentile ranges for most connection metrics. [E01.is_GET_mthd, E01.http_status_error, E02.prediction]

## Security interpretation

1. The traffic aligns with benign web activity, such as a file download or API request, given the HTTP GET method, error handling, and file transfer (459 bytes), though these features are atypical for benign flows. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes, E01.http_status_error]
2. The connection state SF (normal HTTP request/response) does not inherently indicate malicious intent, but the high web-class prediction (0.9996) and SHAP contributions (e.g., GET method, error status) strongly suggest web-related benign activity. [E05.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_status_error]

## Alternative explanations

1. While benign percentile ranges for most connection metrics (e.g., duration, packet counts) suggest non-malicious behavior, the HTTP-specific features (GET method, error status, file transfer) are atypical for benign flows and contribute to the detector’s classification.
2. The absence of malicious indicators (e.g., flooding, probes, or repeated connection attempts) does not fully exclude benign web traffic with atypical patterns, such as failed downloads or misconfigured API calls.

## Uncertainty

Low uncertainty due to the high detector confidence (0.9996) and strong alignment of HTTP-specific features with web traffic. However, the presence of error status and file transfer activity introduces minor ambiguity, as these could indicate benign edge cases (e.g., failed requests).

## Limitations

1. The detector’s SHAP explanation attributes features to model training data rather than real-world causality, meaning the classification does not definitively confirm benign intent.
2. The absence of malicious indicators (e.g., CAPEC-469 HTTP DoS patterns) does not rule out benign web traffic with atypical patterns, such as error-prone file transfers.

## Recommended response

Monitor for repeated or suspicious file transfer activity within the same session. If this is part of a larger web interaction (e.g., a user session), log the event for further review. No immediate action is required for benign classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234752-8c5ba5-T01` | observation | {"record_id": "C064660", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T234752-8c5ba5-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T234752-8c5ba5-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T234752-8c5ba5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T234752-8c5ba5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2247, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.3, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T234752-8c5ba5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.is_GET_mthd | `INV-20261214T234752-8c5ba5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T234752-8c5ba5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T234752-8c5ba5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T234752-8c5ba5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T234752-8c5ba5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.files_total_bytes | `INV-20261214T234752-8c5ba5-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T234752-8c5ba5-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_is_GET_mthd | `INV-20261214T234752-8c5ba5-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_status_error | `INV-20261214T234752-8c5ba5-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1304, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 19199 prompt + 2033 completion tokens, 42.68 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.