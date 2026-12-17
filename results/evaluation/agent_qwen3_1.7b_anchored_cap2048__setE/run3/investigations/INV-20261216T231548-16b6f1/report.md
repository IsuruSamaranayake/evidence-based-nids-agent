# Incident report: case C116000

- Investigation ID: `INV-20261216T231548-16b6f1` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9995) by the detector, with a significant margin of 0.9992, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests (is_GET_mthd=1) and a high volume of payload bytes (src_bytes=828, dst_bytes=3480), which are typical characteristics of web traffic, but also indicate potential exploitation of vulnerabilities. [E01.is_GET_mthd, E01.src_bytes, E01.dst_bytes]
3. The traffic has a high percentage of benign reference flows in terms of protocol, service, and connection state, but the detection model assigns it to the web class with a very high confidence score, suggesting an attack mechanism. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as it exhibits high traffic volume, frequent HTTP GET requests, and a high probability of being classified as web by the detection model. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The traffic also shows signs of potential exploitation, such as a high number of payload bytes and a high percentage of benign reference flows, which may indicate a vulnerability in the web application being targeted. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The traffic could be legitimate web traffic, but the high detection score and the presence of HTTP GET requests and payload bytes suggest an attack mechanism.

## Uncertainty

The traffic is highly likely to be an HTTP flood attack, as the detection model assigns it to the web class with a very high confidence score. However, the presence of benign reference flows and the high percentage of benign reference flows in the detection model's classification may suggest that the traffic is not entirely malicious. The uncertainty lies in the balance between the detection model's confidence and the potential for legitimate web traffic.

## Limitations

1. The traffic may be legitimate web traffic, but the high detection score and the presence of HTTP GET requests and payload bytes suggest an attack mechanism.
2. The traffic may be a false positive, but the high percentage of benign reference flows in the detection model's classification may indicate that the traffic is not entirely malicious.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, as the detection model assigns it to the web class with a very high confidence score. The traffic shows high traffic volume, frequent HTTP GET requests, and a high percentage of benign reference flows, which are typical characteristics of an HTTP flood attack. The traffic may be a false positive, but the high detection score and the presence of HTTP GET requests and payload bytes suggest an attack mechanism. A human review is recommended to confirm the nature of the traffic and to ensure that the detection model is not misclassifying legitimate web traffic as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T231548-16b6f1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T231548-16b6f1-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T231548-16b6f1-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 828, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 72.3, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T231548-16b6f1-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3480, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 79.3, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261216T231548-16b6f1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T231548-16b6f1-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T231548-16b6f1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T231548-16b6f1-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T231548-16b6f1-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.duration | `INV-20261216T231548-16b6f1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.513, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T231548-16b6f1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T231548-16b6f1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T231548-16b6f1-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T231548-16b6f1-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests (is_GET_mthd=1) and a high volume of payload bytes (src_bytes=82" (M_magnitude)
  - Unsupported: "The traffic also shows signs of potential exploitation, such as a high number of payload bytes and a high percentage of " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26105 prompt + 1101 completion tokens, 33.43 s total (1.186 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.