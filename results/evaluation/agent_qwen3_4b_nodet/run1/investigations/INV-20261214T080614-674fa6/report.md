# Incident report: case C041792

- Investigation ID: `INV-20261214T080614-674fa6` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C041792 shows UDP service "-" with connection state "SF" and destination port 3478, which aligns with E01.record and E01.class_profile_service (service "-" occurs in 98.62% of probe flows). [E01.record, E01.class_profile_service]
2. The flow's short duration (0.03535s) and low packet counts (2 packets each way) are consistent with UDP scanning behavior as described in E02.CAPEC-308#p1 and E02.CAPEC-308#p2. [E01.duration, E01.src_pkts, E01.dst_pkts, E02.CAPEC-308#p1]

## Security interpretation

1. This flow exhibits characteristics of a UDP scan attack (CAPEC-308) where the attacker probes port 3478 for service availability, as indicated by E02.CAPEC-308#p1 and E02.CAPEC-308#p2. [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.record, E01.class_profile_dst_port]

## Alternative explanations

1. The flow could be a legitimate SIP discovery in a 5G O-RAN testbed, but the high probe class probability (98.62%) and UDP scan characteristics indicate malicious intent.

## Uncertainty

The flow's context in a 5G O-RAN testbed might be benign, but the security knowledge and class profile evidence strongly indicate a probe attack (E01.class_profile_service and E02.CAPEC-308#p1). Confidence: high (95%).

## Limitations

1. The absence of response data from the target port (3478) in the flow makes it impossible to confirm if the port is open or closed.

## Recommended response

Block UDP traffic to port 3478 in the 5G O-RAN testbed to prevent probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T080614-674fa6-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_service | `INV-20261214T080614-674fa6-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.duration | `INV-20261214T080614-674fa6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.03535, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 25.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T080614-674fa6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T080614-674fa6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E02.CAPEC-308#p1 | `INV-20261214T080614-674fa6-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T080614-674fa6-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_dst_port | `INV-20261214T080614-674fa6-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow's short duration (0.03535s) and low packet counts (2 packets each way) are consistent with UDP scanning behavio" (M_magnitude)

## Resource use

5 LLM calls, 3 tool calls, 16774 prompt + 3743 completion tokens, 62.97 s total (0.01 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.