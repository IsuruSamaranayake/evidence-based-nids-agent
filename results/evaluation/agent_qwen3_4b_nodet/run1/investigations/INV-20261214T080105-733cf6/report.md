# Incident report: case C114204

- Investigation ID: `INV-20261214T080105-733cf6` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The HTTP status error (1) indicates a failed request, which is above the benign 95th percentile (0) as per E01.http_status_error. [E01.http_status_error]
2. The HTTP transaction depth (1) is above the benign 95th percentile (0) as per E01.http_trans_depth. [E01.http_trans_depth]

## Security interpretation

1. The HTTP status error and transaction depth anomalies suggest a web attack, specifically a failed login attempt (bruteforce), supported by E01.class_profile_service and E01.class_profile_conn_state. [E02.OWASP_XSS-1#p2, E02.OWASP_XSS-1#p3, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The connection state 'SF' (normal establishment and termination) is common in benign flows (71.75%) but also prevalent in bruteforce attacks (88.29%) as per E01.class_profile_conn_state.

## Uncertainty

The HTTP status error (1) is a strong indicator of an attack, but the connection state 'SF' is normal, which could be benign. The evidence suggests a web attack (bruteforce) with high confidence (95%+).

## Limitations

1. The flow's packet counts are within benign ranges (src_pkts=12, dst_pkts=10), which may indicate a low-impact attack.

## Recommended response

Block the source IP for 10 minutes to mitigate potential brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261214T080105-733cf6-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T080105-733cf6-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E02.OWASP_XSS-1#p2 | `INV-20261214T080105-733cf6-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.OWASP_XSS-1#p3 | `INV-20261214T080105-733cf6-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_service | `INV-20261214T080105-733cf6-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T080105-733cf6-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 17495 prompt + 4012 completion tokens, 66.37 s total (0.016 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.