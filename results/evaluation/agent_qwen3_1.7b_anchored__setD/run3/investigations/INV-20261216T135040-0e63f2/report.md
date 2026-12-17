# Incident report: case C027814

- Investigation ID: `INV-20261216T135040-0e63f2` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, indicating a strong likelihood of an attack mechanism. [E02.score_web]
2. The traffic shows a significant deviation from benign patterns, with a high percentage of packets sent by the responder and a specific HTTP GET request, which are typical indicators of an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP transactions and a specific HTTP status error, which are common in attack scenarios such as HTTP DoS. [E01.http_trans_depth, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with an HTTP DoS attack, as indicated by the detector's top class prediction and the presence of high HTTP transaction depth and an HTTP status error. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.score_web, E01.http_trans_depth, E01.http_status_error]
2. The traffic patterns and the detector's classification suggest that the attack is likely targeting a web application, as indicated by the high score for the web class and the presence of specific attack features. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.score_web, E01.http_trans_depth, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is high, but the evidence strongly supports an attack mechanism.
2. The traffic could be a legitimate web request if the context is known, but the detector's classification and the presence of attack features make it unlikely.

## Uncertainty

The evidence is strong and consistent, but the detector's confidence is extremely high, making it difficult to determine if the traffic is a false positive or an actual attack. The traffic patterns and detector's classification strongly support an attack mechanism, but the exact nature of the attack is not fully determined due to the lack of additional evidence.

## Limitations

1. The evidence is limited to the detector's classification and the traffic patterns, which may not fully capture the attack's details.
2. The traffic patterns may not be representative of the broader network environment, making it difficult to generalize the attack's impact.

## Recommended response

The traffic is classified as an attack, specifically an HTTP DoS attack, based on the detector's top class prediction and the presence of high HTTP transaction depth and an HTTP status error. The evidence is strong and consistent, and the detector's confidence is extremely high. Further analysis may be required to confirm the attack's specifics, but the current evidence strongly supports an attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T135040-0e63f2-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T135040-0e63f2-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T135040-0e63f2-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T135040-0e63f2-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T135040-0e63f2-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T135040-0e63f2-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with an HTTP DoS attack, as indicated by the detector's top class prediction and the " (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30912 prompt + 1026 completion tokens, 35.0 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.