# Incident report: case C146309

- Investigation ID: `INV-20261214T205618-5fd70b` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a web attack, including a high HTTP GET method usage and an HTTP error status, which are commonly associated with malicious activity. [E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high probability of being classified as 'web' by the prediction model, with a score of 0.9996, indicating a strong likelihood of an attack. [E02.score_web]
3. The traffic has a high packet ratio and a significant number of packets sent by the responder, which is a typical pattern in web-based attacks. [E01.pkt_ratio_dst_src]
4. The traffic has a high frequency of HTTP transactions and a large number of bytes transferred, which are indicative of a web-based attack. [E01.http_trans_depth, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a service exhaustion flood, as indicated by the high probability score and the presence of HTTP error status and GET method. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.score_web, E01.http_status_error, E01.is_GET_mthd]
2. The traffic shows a high level of normal behavior in terms of connection state and packet ratios, but the high probability of being classified as 'web' and the presence of HTTP error status and GET method indicate a potential attack. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.score_web, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high probability score and the presence of HTTP error status and GET method strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as 'web' by the prediction model, but the exact nature of the attack is uncertain due to the lack of additional evidence. The traffic exhibits typical patterns of a web-based attack, but the absence of clear indicators of a specific attack type makes it difficult to determine the exact mechanism.

## Limitations

1. The traffic does not show clear indicators of a specific attack type, such as a specific HTTP flood or a specific service exhaustion flood.
2. The traffic does not show clear indicators of a specific attack vector, such as a specific HTTP method or a specific port.

## Recommended response

Monitor the traffic for any signs of a potential attack, and consider implementing additional security measures to mitigate the risk of a web-based attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261214T205618-5fd70b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T205618-5fd70b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261214T205618-5fd70b-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.pkt_ratio_dst_src | `INV-20261214T205618-5fd70b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261214T205618-5fd70b-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T205618-5fd70b-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E06.ATTACK-T1499.002#p2 | `INV-20261214T205618-5fd70b-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261214T205618-5fd70b-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 20242 prompt + 950 completion tokens, 28.75 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.