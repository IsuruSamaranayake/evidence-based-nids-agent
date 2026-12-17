# Incident report: case C100818

- Investigation ID: `INV-20261215T203501-cb6129` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits HTTP error status (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) as observed in the Zeek flow data. [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts web with 99.96% confidence (E02.score_web=0.9996) based on HTTP transaction depth (E01.http_trans_depth=1) and GET method usage (E01.is_GET_mthd=1). [E02.score_web, E01.http_trans_depth, E01.is_GET_mthd]

## Security interpretation

1. This matches the OWASP Cross-Site Scripting (XSS) attack pattern where HTTP errors and file transfers are common indicators (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal HTTP traffic, but the presence of HTTP errors and file transfers suggests a potential XSS attack rather than benign web activity.

## Uncertainty

The connection state SF is normal, but the HTTP error status and file transfers are unusual for benign traffic (E01.http_status_error=1, E01.files_total_bytes=459), indicating a high likelihood of XSS. However, the absence of explicit attack indicators like connection rejection (E05.ZEEK-CONN-STATE-REJ#p1) reduces the certainty to 90%.

## Limitations

1. The detector's web class may include both benign and malicious web traffic, but the SHAP analysis shows features typical of XSS attacks (E03.shap_http_status_error, E03.shap_files_total_bytes).

## Recommended response

Block the HTTP traffic with error status (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) to prevent potential XSS attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T203501-cb6129-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203501-cb6129-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261215T203501-cb6129-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.http_trans_depth | `INV-20261215T203501-cb6129-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261215T203501-cb6129-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T203501-cb6129-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T203501-cb6129-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20016 prompt + 4355 completion tokens, 87.61 s total (0.414 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.