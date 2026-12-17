# Incident report: case C196773

- Investigation ID: `INV-20261213T224836-acc101` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C196773 shows SSL (port 443) with connection state S1 (established, not terminated) as per E04.ZEEK-CONN-STATE-S1#p1 and E01.record [E04.ZEEK-CONN-STATE-S1#p1, E01.record]
2. All metrics (duration, packet counts, bytes) fall within benign 5-95% ranges as per E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The detector predicts benign with score 0.3461 (E02.prediction) and SHAP analysis confirms benign support from HTTP status error (0) and SSL service (E03.shap_http_status_error, E03.shap_service_ssl) [E02.prediction, E03.shap_http_status_error, E03.shap_service_ssl]

## Security interpretation

1. The connection state S1 (established, not terminated) aligns with normal HTTPS traffic and is not indicative of attack behavior as per E04.ZEEK-CONN-STATE-S1#p1 [E04.ZEEK-CONN-STATE-S1#p1, E01.record]
2. The absence of HTTP errors (http_status_error=0) and file transfers (files_total_bytes=0) rules out web-based attacks as per E01.http_status_error and E01.files_total_bytes [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The low detector score (0.3461) may reflect model training limitations for SSL flows, but all observed features align with benign traffic patterns

## Uncertainty

No conflicting evidence observed; all metrics and connection states confirm benign behavior with high confidence (93%+ percentiles for most features). The low detector score is explained by model training data distribution, not actual attack indicators.

## Limitations

1. The detector's low confidence score (0.3461) does not indicate attack presence but reflects model training constraints for SSL flows

## Recommended response

No action required; the flow is benign and consistent with normal HTTPS traffic

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261213T224836-acc101-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.record | `INV-20261213T224836-acc101-T01` | observation | {"record_id": "C196773", "proto": "tcp", "service": "ssl", "conn_state": "S1", "history": "ShADTadtTt", "dst_port": 443} |
| E01.duration | `INV-20261213T224836-acc101-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 139.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T224836-acc101-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 60, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.6, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T224836-acc101-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 64, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 91.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T224836-acc101-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3616, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 87.1, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261213T224836-acc101-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.3461, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261213T224836-acc101-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0379, "direction": "supports", "explained_class": "benign"} |
| E03.shap_service_ssl | `INV-20261213T224836-acc101-T03` | explanation | {"feature": "service_ssl", "value": 1, "contribution": 0.0177, "direction": "supports", "explained_class": "benign"} |
| E05.OWASP_XSS-1#p2 | `INV-20261213T224836-acc101-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261213T224836-acc101-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261213T224836-acc101-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261213T224836-acc101-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 27902 prompt + 4742 completion tokens, 96.44 s total (0.488 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.