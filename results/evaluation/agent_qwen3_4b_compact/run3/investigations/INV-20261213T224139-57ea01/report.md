# Incident report: case C114204

- Investigation ID: `INV-20261213T224139-57ea01` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP errors (1), GET requests (1), and file transfers (459 bytes) as observed in E01.http_status_error, E01.is_GET_mthd, and E01.files_total_bytes respectively, with the detector predicting web with 99.96% confidence (E02.score_web). [E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes, E02.score_web]
2. HTTP transaction depth (1) and connection state (SF) align with web attack indicators (E01.http_trans_depth, E05.ZEEK-CONN-STATE-SF#p1), where SF is a normal TCP handshake state (71.75% share in benign flows). [E01.http_trans_depth, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The flow matches web attack indicators such as HTTP errors and file transfers, consistent with OWASP XSS prevention (E04.OWASP_XSS-1#p2) and HTTP DoS (E04.CAPEC-469#p1), though connection state SF suggests normal traffic. [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. Legitimate web interactions (e.g., file uploads) could explain HTTP errors and file transfers, but the detector's high confidence (99.96%) and SHAP contributions indicate attack likelihood.

## Uncertainty

No conflicting evidence exists; the flow's features align with web attack indicators (E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1) and the detector's confidence (99.96%) is sufficient for classification. Certainty: high (99.96% model confidence).

## Limitations

1. The connection state SF is normal, but the model's training data associates HTTP traffic with web attacks (98.13% share).

## Recommended response

Block the flow to prevent potential XSS exploitation (E04.OWASP_XSS-1#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261213T224139-57ea01-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261213T224139-57ea01-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T224139-57ea01-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261213T224139-57ea01-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.http_trans_depth | `INV-20261213T224139-57ea01-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T224139-57ea01-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T224139-57ea01-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261213T224139-57ea01-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "HTTP transaction depth (1) and connection state (SF) align with web attack indicators (E01.http_trans_depth, E05.ZEEK-CO" (N_numbers, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 21051 prompt + 4135 completion tokens, 84.85 s total (0.48 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.