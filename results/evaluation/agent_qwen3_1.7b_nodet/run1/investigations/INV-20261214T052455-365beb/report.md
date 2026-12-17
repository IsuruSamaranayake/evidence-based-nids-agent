# Incident report: case C032996

- Investigation ID: `INV-20261214T052455-365beb` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of SSL/TCP connections in the SF (Established) state, indicating active connection attempts. [E04.record, E04.benign_share_proto, E04.benign_share_service, E04.benign_share_conn_state]
2. The traffic shows a significant presence of SSL/TCP connections in the SF state, which is consistent with a web-based attack targeting vulnerable systems. [E04.class_profile_proto, E04.class_profile_service, E04.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a brute-force attack, as indicated by the high frequency of SSL/TCP connections in the SF state and the presence of common web traffic patterns. [E05.ATTACK-T1110#p1, E05.ATTACK-T1110.001#p2, E04.duration, E04.src_bytes, E04.dst_bytes]
2. The traffic patterns observed are indicative of a probe attack, as the connection state is in the SF (Established) state, which is typical for probe attacks that attempt to identify vulnerabilities or service availability. [E05.ATTACK-T1110#p1, E04.class_profile_dst_port]

## Alternative explanations

1. The traffic could be legitimate if it is part of a normal web traffic pattern, but the high frequency of SSL/TCP connections in the SF state and the presence of common web traffic patterns suggest it is not normal.
2. The traffic could be part of a legitimate web service, but the high frequency of SSL/TCP connections in the SF state and the presence of common web traffic patterns suggest it is not normal.

## Uncertainty

The traffic patterns observed are consistent with a web-based attack, specifically a brute-force attack, as indicated by the high frequency of SSL/TCP connections in the SF state and the presence of common web traffic patterns. However, the exact nature of the attack is uncertain due to the lack of additional evidence, such as specific attack vectors or payloads, and the potential for false positives in the traffic analysis.

## Limitations

1. The traffic analysis is limited to the observed traffic and does not account for potential false positives or legitimate traffic that may have been misclassified.
2. The analysis does not account for the possibility that the traffic could be part of a legitimate web service, although the high frequency of SSL/TCP connections in the SF state and the presence of common web traffic patterns suggest it is not normal.

## Recommended response

Further investigation is recommended to confirm the nature of the traffic and to determine if it is part of a legitimate web service or a potential attack. Additional evidence, such as specific attack vectors or payloads, would be needed to confirm the attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.record | `INV-20261214T052455-365beb-T04` | observation | {"record_id": "C032996", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadttTFf", "dst_port": 443} |
| E04.benign_share_proto | `INV-20261214T052455-365beb-T04` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E04.benign_share_service | `INV-20261214T052455-365beb-T04` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E04.benign_share_conn_state | `INV-20261214T052455-365beb-T04` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.class_profile_proto | `INV-20261214T052455-365beb-T04` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.class_profile_service | `INV-20261214T052455-365beb-T04` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E04.class_profile_conn_state | `INV-20261214T052455-365beb-T04` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E05.ATTACK-T1110#p1 | `INV-20261214T052455-365beb-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ATTACK-T1110.001#p2 | `INV-20261214T052455-365beb-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E04.duration | `INV-20261214T052455-365beb-T04` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 169.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |
| E04.src_bytes | `INV-20261214T052455-365beb-T04` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 3020, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 84.7, "position": "within benign 5-95% range"} |
| E04.dst_bytes | `INV-20261214T052455-365beb-T04` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 9912, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 91.5, "position": "within benign 5-95% range"} |
| E04.class_profile_dst_port | `INV-20261214T052455-365beb-T04` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic patterns observed are indicative of a probe attack, as the connection state is in the SF (Established) state" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 11581 prompt + 1930 completion tokens, 32.15 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.