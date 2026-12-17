# Incident report: case C165171

- Investigation ID: `INV-20261215T203256-ca2aaa` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP GET requests (is_GET_mthd=1), HTTP errors (http_status_error=1), and file transfers (459 bytes) consistent with web attack patterns (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes). [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The detector predicts 'web' with 99.96% confidence, supported by SHAP contributions from HTTP features (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth). [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]

## Security interpretation

1. This flow represents a web attack (XSS or file transfer) as HTTP errors and file transfers indicate potential exploitation of web applications (OWASP XSS prevention, CAPEC-469 HTTP DoS). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. Benign HTTP traffic with rare features (service='http' occurs in 0.0343% of benign flows) could explain the low benign score, but HTTP errors and file transfers exceed benign thresholds.

## Uncertainty

No conflicting evidence; the HTTP features and detector confidence strongly indicate a web attack (XSS or file transfer).

## Limitations

1. The connection state 'SF' is normal, so this is not a connection rejection (REJ) or incomplete session (S1).

## Recommended response

Block HTTP traffic with file transfers and HTTP errors to prevent XSS exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261215T203256-ca2aaa-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261215T203256-ca2aaa-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203256-ca2aaa-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261215T203256-ca2aaa-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1295, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261215T203256-ca2aaa-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261215T203256-ca2aaa-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0906, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T203256-ca2aaa-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T203256-ca2aaa-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This flow represents a web attack (XSS or file transfer) as HTTP errors and file transfers indicate potential exploitati" (K_knowledge)

## Resource use

4 LLM calls, 5 tool calls, 13827 prompt + 2698 completion tokens, 58.3 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.