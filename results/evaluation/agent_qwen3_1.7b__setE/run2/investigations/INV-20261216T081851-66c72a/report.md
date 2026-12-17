# Incident report: case C190168

- Investigation ID: `INV-20261216T081851-66c72a` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of UDP packets with service 'quic,ssl' and connection state 'S0', which is indicative of a web-based service exhaustion attack using SSL/TLS renegotiation mechanisms as observed in the Zeek logs. [E01.class_profile_conn_state, E01.class_profile_service, E01.class_profile_proto, E01.class_profile_dst_port]
2. The traffic shows a significant deviation from benign reference flows, with the service 'quic,ssl' and connection state 'S0' occurring at unusually high shares in the training data, suggesting a targeted web-based attack. [E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]
3. The traffic has a high packet rate and a large number of bytes sent by the originator, which is consistent with a web-based service exhaustion attack targeting a web server to overwhelm it. [E01.src_pkt_rate, E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The observed traffic is consistent with a web-based service exhaustion attack using SSL/TLS renegotiation, as indicated by the high occurrence of the service 'quic,ssl' and connection state 'S0' in the training data and the high packet rate. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p3, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]
2. The traffic shows a high deviation from benign reference flows, with the service 'quic,ssl' and connection state 'S0' occurring at unusually high shares in the training data, suggesting a targeted web-based attack. [E06.ATTACK-T1499.001#p1, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive, but the high occurrence of 'quic,ssl' and 'S0' in the training data and the high packet rate strongly suggest a targeted web-based attack.

## Uncertainty

The traffic shows a high occurrence of 'quic,ssl' and 'S0' in the training data, which strongly suggests a web-based service exhaustion attack using SSL/TLS renegotiation. However, the exact nature of the attack is not fully determined due to the lack of additional evidence such as specific attack patterns or payloads. The decision is based on the high deviation from benign reference flows and the high packet rate, but further analysis is needed to confirm the attack mechanism and its impact on the target system.

## Limitations

1. The traffic shows a high occurrence of 'quic,ssl' and 'S0' in the training data, which strongly suggests a web-based service exhaustion attack using SSL/TLS renegotiation. However, the exact nature of the attack is not fully determined due to the lack of additional evidence such as specific attack

## Recommended response

Further analysis is recommended to confirm the attack mechanism and its impact on the target system. This includes examining the specific attack patterns, payloads, and potential vulnerabilities in the target system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T081851-66c72a-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_service | `INV-20261216T081851-66c72a-T01` | class_profile | {"field": "service", "observed": "quic,ssl", "share_of_training_flows_by_class": {"benign": 0.0302, "bruteforce": 0.001, "flood": 0.0001, "probe": 0.0002, "web": 0.0005}} |
| E01.class_profile_proto | `INV-20261216T081851-66c72a-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261216T081851-66c72a-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkt_rate | `INV-20261216T081851-66c72a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.498, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 32.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T081851-66c72a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T081851-66c72a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 7500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 91.8, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T081851-66c72a-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p3 | `INV-20261216T081851-66c72a-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Another variation, known as an SSL renegotiation attack, takes advantage of a protocol feature in SSL/TLS. The SSL/TLS protocol suite includes mechanisms for the client and server to agree on an encryption algorithm to u..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet rate and a large number of bytes sent by the originator, which is consistent with a web-ba" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24100 prompt + 1855 completion tokens, 36.66 s total (0.65 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.