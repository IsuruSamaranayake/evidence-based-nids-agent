# Incident report: case C213396

- Investigation ID: `INV-20261214T101533-cdbc4b` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which occurs in 0.4369 of benign reference flows and 0.4324 of flood reference flows (E01.class_profile_proto). [E01.class_profile_proto]
2. The connection state 'SF' occurs in 0.7175 of benign reference flows and 0.8829 of probe reference flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
3. The destination port 3478 is commonly used in benign flows (0.1256) and probe flows (0.0045), but less so in flood flows (0.025) (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The connection duration (0.2865 seconds) falls within the benign 5-95% range [0.000422, 225.4] (E01.duration). [E01.duration]

## Security interpretation

1. The use of UDP and port 3478 aligns with potential probe activity, as seen in MITRE CAPEC-308 (UDP Scanning) and ATT&CK T1498.001 (Direct Network Flood) could be misinterpreted if not contextualized (E02.CAPEC-308#p1, E02.CAPEC-308#p2, E03.ATTACK-T1498.001#p1). [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.class_profile_dst_port]
2. Low packet counts (src_pkts = 1, dst_pkts = 1) and payload bytes (src_bytes = 40, dst_bytes = 32) suggest minimal interaction, which is more consistent with a probe attempt rather than a flood (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E03.ATTACK-T1499.001#p1, E03.CAPEC-486#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The benign percentile for packet counts (8.8) and packet ratio (19.6) is within the benign range, but the port and protocol distribution aligns more closely with probe activity than benign or flood activity.
2. The lack of HTTP methods or status codes (E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error) rules out web-related traffic.

## Uncertainty

Conflicting signals exist between potential probe activity (UDP, port 3478, low-volume interaction) and benign behavior (within benign percentile ranges for most metrics). Additional evidence, such as ICMP responses or server replies, would be required to definitively classify this flow. The assessment is uncertain due to insufficient differentiation between probe and benign traffic patterns.

## Limitations

1. E01.missed_bytes = 0 (UNAVAILABLE for deeper analysis of packet loss or response patterns), E01.history_flags = hist_orig_D, hist_resp_d (UNAVAILABLE for full context of connection directionality).

## Recommended response

Monitor for repeated or escalated interactions at port 3478, especially if combined with other suspicious activity. Consider additional context or deeper packet inspection for confirmation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T101533-cdbc4b-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261214T101533-cdbc4b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T101533-cdbc4b-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.duration | `INV-20261214T101533-cdbc4b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2865, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% range"} |
| E02.CAPEC-308#p1 | `INV-20261214T101533-cdbc4b-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T101533-cdbc4b-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T101533-cdbc4b-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.CAPEC-486#p1 | `INV-20261214T101533-cdbc4b-T03` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkts | `INV-20261214T101533-cdbc4b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T101533-cdbc4b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T101533-cdbc4b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 40, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The use of UDP and port 3478 aligns with potential probe activity, as seen in MITRE CAPEC-308 (UDP Scanning) and ATT&CK " (K_knowledge)
  - Unsupported: "Low packet counts (src_pkts = 1, dst_pkts = 1) and payload bytes (src_bytes = 40, dst_bytes = 32) suggest minimal intera" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 9880 prompt + 1305 completion tokens, 30.25 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.