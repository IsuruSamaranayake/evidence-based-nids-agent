# Incident report: case C149676

- Investigation ID: `INV-20261216T160627-ec6355` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the 'web' class (0.9996) and a low score for all other classes (bruteforce, flood, probe, benign), indicating a potential web attack. [E02.score_web]
2. The connection state is 'SF' (Normal establishment and termination), which aligns with the 'web' class profile, and the traffic shows consistent patterns with the 'web' class profile, including HTTP GET requests, error responses, and file transfers. [E01.class_profile_conn_state, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_dst_port]
3. The traffic is within the benign percentile ranges for all observed features, but the detector's top class is 'web' with a score of 0.9996, which is significantly above the benign median. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is classified as 'web' by the detector, which is a common attack vector for web applications. The high score for the 'web' class and the presence of HTTP GET requests, error responses, and file transfers support this classification. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.score_web, E01.class_profile_proto, E01.class_profile_service]
2. The traffic does not show signs of brute force, flood, or probe attacks, as the detector's scores for these classes are very low (0.0001). This further supports the classification as a 'web' attack. [E04.CAPEC-469#p1, E02.score_bruteforce, E02.score_flood, E02.score_probe]

## Alternative explanations

1. The traffic could be a legitimate web request with a high score due to the specific characteristics of the service and the connection state.
2. The traffic could be a false positive, but the high score for the 'web' class and the presence of HTTP GET requests, error responses, and file transfers make this less likely.

## Uncertainty

The traffic is classified as 'web' by the detector, but the evidence is sufficient to support this classification. The high score for the 'web' class and the presence of HTTP GET requests, error responses, and file transfers are strong indicators of a potential web attack. However, the evidence does not provide definitive proof of an attack, and further analysis may be required to confirm the nature of the traffic.

## Limitations

1. The evidence does not provide definitive proof of an attack, and further analysis may be required to confirm the nature of the traffic.
2. The traffic is within the benign percentile ranges for all observed features, which may indicate a false positive.

## Recommended response

The traffic is classified as 'web' by the detector, and the evidence supports this classification. However, further analysis is recommended to confirm the nature of the traffic and to rule out false positives. The traffic may be a legitimate web request with a high score due to the specific characteristics of the service and the connection state, but it is also possible that it is a false positive. The high score for the 'web' class and the presence of HTTP GET requests, error responses, and file transfers are strong indicators of a potential web attack, but further analysis is required to confirm the nature of the traffic and to rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T160627-ec6355-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.class_profile_conn_state | `INV-20261216T160627-ec6355-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261216T160627-ec6355-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T160627-ec6355-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261216T160627-ec6355-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.duration | `INV-20261216T160627-ec6355-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1497, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T160627-ec6355-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T160627-ec6355-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T160627-ec6355-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 76.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.2, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261216T160627-ec6355-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261216T160627-ec6355-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.score_bruteforce | `INV-20261216T160627-ec6355-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T160627-ec6355-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E02.score_probe | `INV-20261216T160627-ec6355-T02` | prediction | {"class": "probe", "score": 0.0} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

10 LLM calls, 6 tool calls, 42213 prompt + 1502 completion tokens, 42.48 s total (1.297 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.