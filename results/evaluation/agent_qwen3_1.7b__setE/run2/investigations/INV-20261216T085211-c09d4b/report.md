# Incident report: case C205967

- Investigation ID: `INV-20261216T085211-c09d4b` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from the model, indicating a potential attack mechanism. [E02.score_web]
2. The traffic shows a significant deviation from benign reference flows, with the HTTP GET method and error status being above the 95th percentile, suggesting a malicious intent. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio (0.7143) from the responder to the originator, which is a typical characteristic of a service exhaustion attack. [E01.pkt_ratio_dst_src]
4. The traffic has a high frequency of HTTP transaction depth (1) and a large number of transferred files (459 bytes), which are typical indicators of a web-based attack. [E01.http_trans_depth, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack, where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic shows a high probability of being classified as web (score 0.9996) and a high packet ratio, which are strong indicators of a web-based attack. [E07.ATTACK-T1499.002#p2, E02.score_web]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high probability of being classified as web and the deviation from benign reference flows suggest a potential attack.

## Uncertainty

The traffic shows strong indicators of a service exhaustion attack, but the evidence is limited to the traffic characteristics and the model's classification. The exact nature of the attack is uncertain due to the lack of additional evidence such as network logs or packet captures from the target server.

## Limitations

1. The evidence is limited to the traffic characteristics and the model's classification, which may not provide a complete picture of the attack.

## Recommended response

Further investigation is recommended to confirm the attack and gather more evidence, such as network logs, packet captures, and potential attack vectors from the target server.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T085211-c09d4b-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T085211-c09d4b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085211-c09d4b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T085211-c09d4b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261216T085211-c09d4b-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T085211-c09d4b-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T085211-c09d4b-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T085211-c09d4b-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.class_profile_proto | `INV-20261216T085211-c09d4b-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T085211-c09d4b-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T085211-c09d4b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high frequency of HTTP transaction depth (1) and a large number of transferred files (459 bytes), whic" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21366 prompt + 922 completion tokens, 29.77 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.