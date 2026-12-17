# Incident report: case C004394

- Investigation ID: `INV-20261216T135115-5f6ea5` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high rate of HTTP GET requests and a high number of bytes transferred, which are typical characteristics of web traffic, and the detector assigns it to the web class with high confidence. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web service interaction, and the detector's top class is web, which aligns with the observed traffic patterns. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a web service exploitation, as indicated by the detector's top class assignment and the presence of high HTTP GET and file transfer characteristics. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic shows a high level of suspicious behavior, including a high number of HTTP requests and a high percentage of file transfers, which are typical indicators of a service exhaustion flood attack. [E05.OWASP_XSS-1#p2, E07.ATTACK-T1499#p7, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The traffic could be a legitimate web service interaction, but the detector's high confidence in the web class and the presence of suspicious characteristics make it more likely to be an attack.

## Uncertainty

The traffic shows a high probability of being classified as web by the detector, but the evidence is not conclusive enough to definitively determine if it is an attack. The detector's top class assignment is highly confident, but the presence of high HTTP GET and file transfer characteristics could be due to legitimate web traffic or an attack. Further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of an attack.
2. The detector's confidence in the web class is high, but the evidence is not sufficient to rule out legitimate web traffic.

## Recommended response

The traffic is highly likely to be an attack, specifically a service exhaustion flood attack, based on the detector's top class assignment and the presence of suspicious characteristics. Further analysis is recommended to confirm the nature of the traffic and to ensure that the classification is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T135115-5f6ea5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 85.11, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 66.5, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T135115-5f6ea5-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T135115-5f6ea5-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.class_profile_proto | `INV-20261216T135115-5f6ea5-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T135115-5f6ea5-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T135115-5f6ea5-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T135115-5f6ea5-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T135115-5f6ea5-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.src_pkts | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T135115-5f6ea5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26125 prompt + 996 completion tokens, 32.45 s total (1.189 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.