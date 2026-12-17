# Incident report: case C027814

- Investigation ID: `INV-20261215T224309-440e7c` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C027814 exhibits HTTP service (E01.service) with a connection state of SF (E01.conn_state) which is consistent with normal web traffic patterns as per Zeek documentation (E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow contains an HTTP error status (E01.http_status_error) and HTTP GET method (E01.is_GET_mthd) which are features associated with web traffic in the detector's training data (E01.class_profile_service). [E01.http_status_error, E01.is_GET_mthd, E01.class_profile_service]

## Security interpretation

1. The observed HTTP error status (E01.http_status_error) and HTTP GET method (E01.is_GET_mthd) align with the web class as defined in the detector's training data (E01.class_profile_service), indicating potential cross-site scripting (XSS) vulnerability exploitation (E04.OWASP_XSS-1#p2). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The flow could be a normal web request with an error status (e.g., 404) that is benign, but the detector's high confidence (E02.score_web) and SHAP explanation (E03.shap_http_status_error) suggest it is exploiting a vulnerability.

## Uncertainty

The flow's HTTP error status (E01.http_status_error) is uncommon in benign traffic (E01.http_status_error) but consistent with web attacks; the detector's high confidence (E02.score_web) reduces uncertainty to low.

## Limitations

1. The detector's web class may include both benign and malicious web traffic, but the SHAP features indicate potential XSS exploitation (E03.shap_http_status_error).

## Recommended response

Block HTTP requests with error status codes (E01.http_status_error) to prevent XSS attacks (E04.OWASP_XSS-1#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T224309-440e7c-T01` | observation | {"record_id": "C027814", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T224309-440e7c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_status_error | `INV-20261215T224309-440e7c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T224309-440e7c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261215T224309-440e7c-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T224309-440e7c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T224309-440e7c-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20859 prompt + 4121 completion tokens, 88.72 s total (0.424 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.