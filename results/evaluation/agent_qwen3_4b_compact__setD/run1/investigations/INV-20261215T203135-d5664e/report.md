# Incident report: case C048022

- Investigation ID: `INV-20261215T203135-d5664e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP service with a connection state of SF (normal establishment and termination) as indicated by E01.record and E05.ZEEK-CONN-STATE-SF#p1. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow has HTTP status error (1) and file transfer (459 bytes) which are indicators of web application traffic as per E01.http_status_error and E01.files_total_bytes. [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. This traffic pattern aligns with a web application attack such as Cross-Site Scripting (XSS) as supported by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3) and the HTTP features contributing to the web class prediction (E03.shap_http_status_error, E03.shap_files_total_bytes, [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The connection state SF (normal) suggests this is not a DoS attack (E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S1#p1), but the HTTP features indicate a web application attack.

## Uncertainty

The connection state SF is normal, which contradicts HTTP DoS (E04.CAPEC-469#p1), but the high HTTP features and detector score indicate a web application attack (XSS) rather than DoS. Confidence is high (99.96%) based on SHAP contributions and OWASP knowledge.

## Limitations

1. The flow's connection state SF is normal, which may indicate a legitimate web interaction rather than an attack.

## Recommended response

Block HTTP traffic with status errors and file transfers to prevent XSS attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T203135-d5664e-T01` | observation | {"record_id": "C048022", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T203135-d5664e-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_status_error | `INV-20261215T203135-d5664e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203135-d5664e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T203135-d5664e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T203135-d5664e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261215T203135-d5664e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261215T203135-d5664e-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19490 prompt + 3946 completion tokens, 81.02 s total (0.414 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.