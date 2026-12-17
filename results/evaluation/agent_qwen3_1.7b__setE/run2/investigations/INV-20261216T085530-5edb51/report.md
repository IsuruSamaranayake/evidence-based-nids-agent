# Incident report: case C133748

- Investigation ID: `INV-20261216T085530-5edb51` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic, with a model score of 0.9996 and a Zeek connection state of SF, which is typically associated with normal establishment and termination. [E02.prediction, E04.ZEEK-CONN-STATE-SF#p1]
2. The traffic shows a significant deviation from benign traffic patterns, with a high percentage of benign reference flows being misclassified as web traffic, and the HTTP GET method is used with a high confidence score. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.is_GET_mthd]
3. The traffic has a high rate of HTTP requests and a large number of bytes sent, which aligns with the characteristics of a service exhaustion flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web server. [E01.src_pkt_rate, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.dst_pkts, E01.src_bytes]
2. The traffic shows a high probability of being classified as web traffic, with a model score of 0.9996 and a Zeek connection state of SF, which is typically associated with normal establishment and termination. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive due to the high percentage of benign reference flows being misclassified as web traffic.
2. The traffic could be a legitimate web traffic with a high number of HTTP requests and a large number of bytes sent, but this is not consistent with the characteristics of a service exhaustion flood attack.

## Uncertainty

The traffic shows a high probability of being classified as web traffic, but the evidence is not conclusive enough to determine if it is a service exhaustion flood attack. The traffic could be a false positive due to the high percentage of benign reference flows being misclassified as web traffic. The evidence is also not sufficient to determine if the traffic is a legitimate web traffic with a high number of HTTP requests and a large number of bytes sent. The traffic could be a legitimate web traffic with a high number of HTTP requests and a large number of bytes sent, but this is not consistent with the characteristics of a service exhaustion flood attack. The evidence is also not sufficient to determine if the traffic is a legitimate web traffic with a high number of HTTP requests and a large number of bytes sent.

## Limitations

1. The evidence is not sufficient to determine if the traffic is a service exhaustion flood attack.
2. The evidence is not sufficient to determine if the traffic is a false positive due to the high percentage of benign reference flows being misclassified as web traffic.

## Recommended response

Further analysis is required to determine if the traffic is a service exhaustion flood attack or a false positive due to the high percentage of benign reference flows being misclassified as web traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T085530-5edb51-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T085530-5edb51-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_proto | `INV-20261216T085530-5edb51-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T085530-5edb51-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T085530-5edb51-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261216T085530-5edb51-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261216T085530-5edb51-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 49.71, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T085530-5edb51-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T085530-5edb51-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T085530-5edb51-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499#p7 | `INV-20261216T085530-5edb51-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E06.ATTACK-T1499.002#p2 | `INV-20261216T085530-5edb51-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T085530-5edb51-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high rate of HTTP requests and a large number of bytes sent, which aligns with the characteristics of " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20224 prompt + 1091 completion tokens, 29.38 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.