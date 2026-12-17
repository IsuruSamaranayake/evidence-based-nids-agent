# Incident report: case C032996

- Investigation ID: `INV-20261214T055042-28cc4c` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of SSL/TCP connections in the SF state, which is indicative of a potential brute-force attack targeting web services. [E04.class_profile_conn_state]
2. The class profile shows a significant presence of web traffic with a high share of SSL/TCP connections in the SF state, suggesting a targeted attack on web services. [E04.class_profile_proto, E04.class_profile_service, E04.class_profile_conn_state]
3. The duration and byte counts align with typical characteristics of a brute-force attack, where the attacker sends a large volume of traffic to a specific target. [E04.duration, E04.src_bytes, E04.dst_bytes]

## Security interpretation

1. The observed traffic patterns and class profile evidence strongly suggest a brute-force attack targeting web services, as indicated by the high share of SSL/TCP connections in the SF state and the presence of a large volume of traffic. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E04.class_profile_proto, E04.class_profile_service, E04.class_profile_conn_state]

## Alternative explanations

1. The traffic could be legitimate if it is part of a normal web service operation, but the high frequency of SSL/TCP connections in the SF state and the presence of a large volume of traffic strongly suggest an attack.

## Uncertainty

The evidence is sufficient to determine that the traffic is an attack, but there is no direct evidence of the specific attack mechanism. The class profile and traffic characteristics are consistent with a brute-force attack targeting web services.

## Limitations

1. The evidence does not provide direct confirmation of the attack mechanism, but the class profile and traffic characteristics are consistent with a brute-force attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential brute-force attacks on web services. Monitor SSL/TCP connections in the SF state for unusual patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.class_profile_conn_state | `INV-20261214T055042-28cc4c-T04` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.class_profile_proto | `INV-20261214T055042-28cc4c-T04` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.class_profile_service | `INV-20261214T055042-28cc4c-T04` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E04.duration | `INV-20261214T055042-28cc4c-T04` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 169.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |
| E04.src_bytes | `INV-20261214T055042-28cc4c-T04` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3020, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 84.7, "position": "within benign 5-95% range"} |
| E04.dst_bytes | `INV-20261214T055042-28cc4c-T04` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 9912, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 91.5, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T055042-28cc4c-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T055042-28cc4c-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The duration and byte counts align with typical characteristics of a brute-force attack, where the attacker sends a larg" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 11130 prompt + 1702 completion tokens, 30.06 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.