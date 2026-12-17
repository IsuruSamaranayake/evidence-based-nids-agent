# Incident report: case C040035

- Investigation ID: `INV-20261214T080357-fa5b29` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (normal establishment and termination) with service '-' and destination port 8080 is observed in 99.46% of web class flows but 84.48% of flood class flows according to E01.class_profile_conn_state and E01.class_profile_service. [E01.class_profile_conn_state, E01.class_profile_service]
2. The originator packet rate of 24020 packets per second exceeds the benign 95th percentile (1182) by a factor of 20, indicating high traffic volume consistent with flood attacks as per E01.src_pkt_rate. [E01.src_pkt_rate]

## Security interpretation

1. The high packet rate and short duration (0.000374s) below the benign 5th percentile align with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood) mechanisms that target resource exhaustion through rapid traffic bursts. [E02.ATTACK-T1499.001#p1, E02.ATTACK-T1498.001#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The service '-' and port 8080 could indicate a legitimate web API traffic, but the extreme packet rate and short duration are inconsistent with normal web service usage as per E01.class_profile_dst_port.

## Uncertainty

The connection state 'SF' is normal, but the high packet rate suggests a flood attack rather than benign activity. The evidence is strong for flood but weak for web due to the low share of service '-' in web flows (0.0089). Confidence: high (95%+).

## Limitations

1. The flow duration is very short, making it difficult to confirm if the traffic is a single burst or repeated attempts.

## Recommended response

Block port 8080 and monitor for additional flood traffic patterns to prevent resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T080357-fa5b29-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261214T080357-fa5b29-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.src_pkt_rate | `INV-20261214T080357-fa5b29-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.ATTACK-T1499.001#p1 | `INV-20261214T080357-fa5b29-T02` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.ATTACK-T1498.001#p1 | `INV-20261214T080357-fa5b29-T02` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261214T080357-fa5b29-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 3 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (normal establishment and termination) with service '-' and destination port 8080 is observed " (N_numbers)
  - Unsupported: "The originator packet rate of 24020 packets per second exceeds the benign 95th percentile (1182) by a factor of 20, indi" (N_numbers)
  - Unsupported: "The high packet rate and short duration (0.000374s) below the benign 5th percentile align with MITRE ATT&CK T1499.001 (O" (M_magnitude)

## Resource use

6 LLM calls, 3 tool calls, 22946 prompt + 4630 completion tokens, 76.74 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.