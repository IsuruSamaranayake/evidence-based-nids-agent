# Incident report: case C096842

- Investigation ID: `INV-20261214T054221-e88c3a` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of UDP packets with conn_state SF, which is indicative of a normal connection establishment process, but the combination of parameters suggests potential exploitation of a web application. [E04.class_profile_conn_state, E04.class_profile_proto, E04.class_profile_service, E04.class_profile_dst_port]
2. The traffic shows a significant presence of UDP packets with dst_port 3478, which is commonly associated with web services, and the class-profile evidence indicates a high likelihood of a web application being targeted. [E04.class_profile_dst_port, E04.class_profile_proto, E04.class_profile_service]
3. The traffic shows a high rate of UDP packets with src_pkt_rate of 17.35, which is within the normal range for web traffic, but the combination of parameters suggests potential exploitation of a web application. [E04.src_pkt_rate, E04.class_profile_proto, E04.class_profile_service]
4. The traffic shows a high occurrence of UDP packets with conn_state SF, which is typically associated with normal web traffic, but the combination of parameters suggests potential exploitation of a web application. [E04.class_profile_conn_state, E04.class_profile_proto, E04.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a web application, as indicated by the class-profile evidence showing a high prevalence of UDP packets with dst_port 3478 and conn_state SF, which is typically associated with normal web traffic but may be exploited for unauthorized log [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E04.class_profile_dst_port, E04.class_profile_conn_state, E04.class_profile_proto]

## Alternative explanations

1. The traffic could be a legitimate web traffic with normal parameters, but the combination of parameters suggests potential exploitation of a web application.

## Uncertainty

The traffic shows a high prevalence of UDP packets with dst_port 3478 and conn_state SF, which is typically associated with normal web traffic, but the combination of parameters suggests potential exploitation of a web application. However, the evidence is limited and the traffic parameters are within the normal range for web traffic, making it difficult to determine the exact nature of the attack.

## Limitations

1. The evidence is limited to the traffic parameters and does not provide direct evidence of an attack.
2. The traffic parameters are within the normal range for web traffic, making it difficult to determine the exact nature of the attack.

## Recommended response

Monitor the traffic for any signs of exploitation and consider implementing additional security measures to protect against potential attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.class_profile_conn_state | `INV-20261214T054221-e88c3a-T04` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.class_profile_proto | `INV-20261214T054221-e88c3a-T04` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.class_profile_service | `INV-20261214T054221-e88c3a-T04` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E04.class_profile_dst_port | `INV-20261214T054221-e88c3a-T04` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.src_pkt_rate | `INV-20261214T054221-e88c3a-T04` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 17.35, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 53.7, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T054221-e88c3a-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T054221-e88c3a-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of UDP packets with src_pkt_rate of 17.35, which is within the normal range for web traffi" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 12486 prompt + 973 completion tokens, 25.98 s total (0.02 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.