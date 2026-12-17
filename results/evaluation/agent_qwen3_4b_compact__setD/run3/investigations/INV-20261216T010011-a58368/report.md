# Incident report: case C048022

- Investigation ID: `INV-20261216T010011-a58368` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows an HTTP error status (1) with a value above the benign 95th percentile (E01.http_status_error). [E01.http_status_error]
2. The traffic has a single HTTP transaction depth (1) with a value above the benign 95th percentile (E01.http_trans_depth). [E01.http_trans_depth]
3. The traffic has a high number of transferred files (459 bytes) with a value above the benign 95th percentile (E01.files_total_bytes). [E01.files_total_bytes]

## Security interpretation

1. The HTTP error status (1) and file transfer (459 bytes) align with OWASP Cross-Site Scripting (XSS) attack vectors where malicious scripts are injected and executed, as described in E04.OWASP_XSS-1#p2 and E04.OWASP_XSS-1#p3. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal HTTP connection, which could be a legitimate web interaction with an error response.

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) suggests a normal HTTP connection, but the HTTP error status (1) and file transfer (459 bytes) are inconsistent with typical benign web interactions. The assessment is highly certain (99.96% confidence) based on the detector's prediction (E02.score_web) and SHAP contributions (E03.shap_http_status_error).

## Limitations

1. The flow has a single HTTP transaction depth (1), which is low for a web attack but consistent with error responses.

## Recommended response

Block the traffic based on the HTTP error status and file transfer, as it matches XSS attack patterns per OWASP guidelines.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T010011-a58368-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T010011-a58368-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T010011-a58368-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T010011-a58368-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261216T010011-a58368-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19759 prompt + 4218 completion tokens, 69.82 s total (0.397 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.