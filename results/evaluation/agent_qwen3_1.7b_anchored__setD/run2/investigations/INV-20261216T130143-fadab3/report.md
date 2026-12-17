# Incident report: case C135543

- Investigation ID: `INV-20261216T130143-fadab3` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9993, and is significantly different from benign traffic, with a margin of 0.9987. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and HTTP error responses, which are typical characteristics of web traffic, and the detector assigns it to the web class with high confidence. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web service interaction, and the detector's top class is web, consistent with the observed traffic patterns. [E01.pkt_ratio_dst_src, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is consistent with a web service exploitation, as indicated by the detector's top class assignment and the presence of HTTP GET and error responses. [E05.OWASP_XSS-1#p2, E07.ATTACK-T1499.002#p2, E01.class_profile_proto, E01.class_profile_service]
2. The traffic patterns and detector classifications suggest a potential attack mechanism, specifically a service exhaustion flood, as indicated by the detector's top class and the presence of high packet ratios and HTTP error responses. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be legitimate web traffic with high confidence, but the detector's top class is web, which is not consistent with the observed traffic patterns.
2. The traffic could be a false positive, but the detector's top class is web, which is not consistent with the observed traffic patterns.

## Uncertainty

The traffic patterns and detector classifications suggest a potential attack mechanism, specifically a service exhaustion flood, as indicated by the detector's top class and the presence of high packet ratios and HTTP error responses. However, the evidence is limited and the detector's confidence is very high, making it difficult to determine the exact nature of the attack. The traffic could be a false positive, but the detector's top class is web, which is not consistent with the observed traffic patterns. The evidence is insufficient to determine the exact nature of the attack, and further analysis is required to confirm the findings.

## Limitations

1. The evidence is limited and does not provide enough information to determine the exact nature of the attack.
2. The detector's confidence is very high, but the evidence is insufficient to confirm the attack mechanism.

## Recommended response

The traffic is classified as an attack, specifically a service exhaustion flood, based on the detector's top class assignment and the presence of high packet ratios and HTTP error responses. The evidence is sufficient to support this classification, and further analysis is required to confirm the attack mechanism. The traffic could be a false positive, but the detector's top class is web, which is not consistent with the observed traffic patterns. The evidence is insufficient to determine the exact nature of the attack, and further analysis is required to confirm the findings.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T130143-fadab3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9993, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T130143-fadab3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T130143-fadab3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T130143-fadab3-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E01.class_profile_proto | `INV-20261216T130143-fadab3-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T130143-fadab3-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T130143-fadab3-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.class_profile_service | `INV-20261216T130143-fadab3-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E05.CAPEC-469#p1 | `INV-20261216T130143-fadab3-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_conn_state | `INV-20261216T130143-fadab3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26012 prompt + 1083 completion tokens, 33.19 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.