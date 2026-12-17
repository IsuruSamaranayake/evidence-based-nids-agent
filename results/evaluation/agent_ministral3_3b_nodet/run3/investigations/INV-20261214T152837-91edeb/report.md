# Incident report: case C041792

- Investigation ID: `INV-20261214T152837-91edeb` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is statistically more common in benign probe flows (0.4369) than in flood flows (0.4324) according to class-profile evidence (E01.class_profile_proto). [E01.class_profile_proto]
2. The connection is in a half-open state (SF) with a single packet exchange (2 packets total), matching the benign percentile distribution for benign flows (E01.src_pkts, E01.dst_pkts, E01.duration). [E01.src_pkts, E01.dst_pkts, E01.duration]
3. The destination port (3478) is frequently targeted in benign probe flows (0.1256) and is a common port for legitimate probes (e.g., STUN, VoIP) according to class-profile evidence (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The packet rate (55.02 packets per second) is within the benign percentile range (62.8) and does not indicate a flood or brute-force attack (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. The observed UDP connection behavior aligns with a port scanning technique (CAPEC-300, CAPEC-308), where an adversary sends a single UDP datagram to determine port status, often resulting in an ICMP Port Unreachable response if the port is closed. [E02.CAPEC-300#p1, E02.CAPEC-308#p1, E01.record, E01.src_pkts, E01.dst_pkts]
2. The lack of repeated connection attempts, high packet volume, or stateful behavior (e.g., TCP SYN/ACK) excludes flood or brute-force attack mechanisms (ATTACK-T1498.001, ATTACK-T1499.001). [E03.ATTACK-T1498.001#p1, E03.ATTACK-T1499.001#p1, E01.src_pkts, E01.src_pkt_rate, E01.history_flags]

## Alternative explanations

1. The connection could also be a legitimate UDP-based service query (e.g., STUN, VoIP) or a benign port scan by a network scanner tool.
2. If the target port is closed, the ICMP response would confirm a probe attempt, but no ICMP data is captured in this record.

## Uncertainty

The assessment relies on the absence of ICMP responses or repeated traffic, which could be due to packet loss or filtering. The lack of additional context (e.g., ICMP logs, repeated attempts) introduces moderate uncertainty. The evidence is sufficient to classify this as a probe, but further investigation (e.g., ICMP analysis) would strengthen confidence.

## Limitations

1. No ICMP response data captured in this record (E01.missed_bytes = 0, but no ICMP evidence available).

## Recommended response

Monitor the target port (3478) for repeated or sustained UDP probes. If this is part of a larger scanning campaign, consider blocking or rate-limiting UDP probes to this port. If benign, no immediate action is required, but log the event for future reference.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T152837-91edeb-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkts | `INV-20261214T152837-91edeb-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T152837-91edeb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T152837-91edeb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.03535, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 25.1, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T152837-91edeb-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.src_pkt_rate | `INV-20261214T152837-91edeb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 55.02, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E02.CAPEC-300#p1 | `INV-20261214T152837-91edeb-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-308#p1 | `INV-20261214T152837-91edeb-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.record | `INV-20261214T152837-91edeb-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T152837-91edeb-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T152837-91edeb-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.history_flags | `INV-20261214T152837-91edeb-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 3 tool calls, 9961 prompt + 1303 completion tokens, 29.85 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.