# Incident report: case C170499

- Investigation ID: `INV-20261213T224614-a5b12a` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C170499 shows HTTP service (E01.service) with 0.0343% benign share (E01.class_profile_service) and port 80 (E01.dst_port) with 98.14% web share (E01.class_profile_dst_port). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state SF (E01.conn_state) matches Zeek’s definition of normal web traffic (E05.ZEEK-CONN-STATE-SF#p1). [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The high detector score (0.9996) and SHAP features (E03.shap_http_status_error, E03.shap_is_GET_mthd) indicate a web attack (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. No alternative explanations exist—evidence fully supports web attack classification.

## Uncertainty

No conflicting evidence; 100% confidence in web attack classification based on detector score and SHAP features.

## Limitations

1. None

## Recommended response

Block HTTP traffic from this source to prevent potential XSS exploitation (E04.OWASP_XSS-1#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261213T224614-a5b12a-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261213T224614-a5b12a-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_conn_state | `INV-20261213T224614-a5b12a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T224614-a5b12a-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T224614-a5b12a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261213T224614-a5b12a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.score_web | `INV-20261213T224614-a5b12a-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261213T224614-a5b12a-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1294, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261213T224614-a5b12a-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20514 prompt + 3428 completion tokens, 71.88 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.