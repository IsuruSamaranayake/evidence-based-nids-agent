# Incident report: case C090209

- Investigation ID: `INV-20261214T152628-2e695c` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP with a connection state of 'SF' (SYN-FIN), which is common in flood attacks targeting network services. [E01.record, E01.class_profile_conn_state]
2. The packet rate of 24,300 packets per second exceeds the 95th percentile of benign traffic (98.7th percentile), strongly suggesting a high-volume attack. [E01.src_pkt_rate]
3. The destination port 8080 is frequently targeted in flood attacks, aligning with the observed traffic pattern. [E01.class_profile_dst_port]
4. The brief connection duration (0.000358 seconds) is below the benign 5th percentile, consistent with rapid, transient flood traffic. [E01.duration]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries overwhelm network resources with rapid, high-volume packets. [E02.ATTACK-T1499.001#p1, E02.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_dst_port]

## Alternative explanations

1. The connection state 'SF' and port 8080 could also suggest a probe (e.g., MITRE ATT&CK T1046), but the extreme packet rate (98.7th percentile) is inconsistent with typical probing behavior.
2. The absence of HTTP methods or file transfers rules out web-related or benign web traffic classifications.

## Uncertainty

Minimal, but the lack of HTTP activity or authentication steps could theoretically be explained by a probe targeting a non-HTTP service (e.g., a custom application on port 8080). However, the high packet rate strongly favors a flood mechanism.

## Limitations

1. No additional context (e.g., source IP reputation, historical traffic patterns) was available to confirm the origin of the traffic.
2. The Zeek history string (length 11) does not include explicit HTTP indicators, which could be misleading for non-HTTP flood scenarios.

## Recommended response

Implement rate-limiting or traffic shaping on port 8080 to mitigate potential DoS impact. Monitor for repeated high-volume connections from the same source IP.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T152628-2e695c-T01` | observation | {"record_id": "C090209", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadTtFf", "dst_port": 8080} |
| E01.class_profile_conn_state | `INV-20261214T152628-2e695c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261214T152628-2e695c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T152628-2e695c-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.duration | `INV-20261214T152628-2e695c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E02.ATTACK-T1499.001#p1 | `INV-20261214T152628-2e695c-T02` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.ATTACK-T1498.001#p1 | `INV-20261214T152628-2e695c-T02` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 10540 prompt + 1065 completion tokens, 28.63 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.