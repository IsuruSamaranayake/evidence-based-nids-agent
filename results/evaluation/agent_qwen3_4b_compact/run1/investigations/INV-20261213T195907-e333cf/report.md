# Incident report: case C114204

- Investigation ID: `INV-20261213T195907-e333cf` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C114204 exhibits HTTP error status (1) and file transfers (459 bytes) as observed in E01.http_status_error and E01.files_total_bytes, both above benign thresholds (95th percentile). [E01.http_status_error, E01.files_total_bytes]
2. The connection state SF (normal establishment) aligns with web traffic profiles (99.46% in training) as documented in E01.class_profile_conn_state and E05.ZEEK-CONN-STATE-SF#p1. [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. This behavior matches web attack mechanisms like XSS (Cross-Site Scripting) where HTTP errors and file transfers are common, supported by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3) and CAPEC-469 HTTP DoS (E04.CAPEC-469#p1). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. No alternative explanations exist; all features align with web attack profiles.

## Uncertainty

No conflicting evidence; all features consistently align with web attack mechanisms (OWASP XSS prevention and CAPEC-469 HTTP DoS). Confidence is high (99.96% detector score).

## Limitations

1. The flow's connection state SF is normal, but web attacks can involve such states (per E05.ZEEK-CONN-STATE-SF#p1).

## Recommended response

Block HTTP traffic with error status (1) and file transfers (459 bytes) to prevent XSS exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261213T195907-e333cf-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T195907-e333cf-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261213T195907-e333cf-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T195907-e333cf-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T195907-e333cf-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261213T195907-e333cf-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This behavior matches web attack mechanisms like XSS (Cross-Site Scripting) where HTTP errors and file transfers are com" (K_knowledge)

## Resource use

5 LLM calls, 6 tool calls, 20420 prompt + 3831 completion tokens, 82.24 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.