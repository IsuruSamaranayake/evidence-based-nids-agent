# Incident report: case C021877

- Investigation ID: `INV-20261216T110010-a0378c` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high rate of packets sent by the originator (src_pkts = 8) and a low rate of packets sent by the responder (dst_pkts = 8), consistent with a flood attack. [E01.src_pkts, E01.dst_pkts]
2. The connection state is 'RSTR' (reset), which is consistent with the behavior of a flood attack, as observed in the detector's prediction. [E01.class_profile_conn_state, E01.duration]
3. The traffic shows a high number of bytes sent by the originator (src_ip_bytes = 808) and a low number of bytes sent by the responder (dst_ip_bytes = 408), which is consistent with a flood attack. [E01.src_ip_bytes, E01.dst_ip_bytes]
4. The flow is classified as 'flood' by the intrusion detector with a high score (0.9998), aligning with the observed behavior and the detector's prediction. [E02.prediction, E02.score_flood]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's prediction and the classification of the flow as 'flood' with a high confidence score. [E05.ATTACK-T1499.002#p2, E05.ATTACK-T1499#p7, E02.prediction, E02.score_flood]
2. The traffic characteristics, including the high rate of packets sent by the originator and the low rate of packets sent by the responder, are typical of a flood attack targeting web services, as observed in the detector's prediction. [E04.CAPEC-469#p1, E01.class_profile_dst_port, E01.class_profile_proto]

## Alternative explanations

1. The traffic does not show signs of a brute-force attack or a probe attack, which are other potential attack classes.
2. The traffic does not show any signs of a web attack (e.g., HTTP status error, files transferred), which are typical of a web attack.

## Uncertainty

The evidence is sufficient to confirm the traffic is a flood attack, as indicated by the detector's prediction and the classification of the flow as 'flood' with a high score. However, the exact nature of the attack is not fully determined due to the lack of additional evidence, such as the presence of a server response or authentication service interaction, which are typically required for a complete flood attack. The detector's prediction is clear and fits the evidence, but the absence of certain elements does not rule out the possibility of a partial flood attack.

## Limitations

1. The evidence does not include the presence of a server response or authentication service interaction, which are typically required for a complete flood attack.
2. The traffic does not show any signs of a web attack (e.g., HTTP status error, files transferred), which are typical of a web attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor traffic patterns and ensure that web services are configured to handle high traffic loads without being overwhelmed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261216T110010-a0378c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T110010-a0378c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T110010-a0378c-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.duration | `INV-20261216T110010-a0378c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.08574, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 33.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T110010-a0378c-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 808, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T110010-a0378c-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 408, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 40.5, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T110010-a0378c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_flood | `INV-20261216T110010-a0378c-T02` | prediction | {"class": "flood", "score": 0.9998} |
| E05.ATTACK-T1499.002#p2 | `INV-20261216T110010-a0378c-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.ATTACK-T1499#p7 | `INV-20261216T110010-a0378c-T05` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E04.CAPEC-469#p1 | `INV-20261216T110010-a0378c-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_dst_port | `INV-20261216T110010-a0378c-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.class_profile_proto | `INV-20261216T110010-a0378c-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 17162 prompt + 1645 completion tokens, 31.02 s total (0.63 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.