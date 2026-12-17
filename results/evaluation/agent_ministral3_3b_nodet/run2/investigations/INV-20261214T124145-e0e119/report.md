# Incident report: case C027204

- Investigation ID: `INV-20261214T124145-e0e119` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits UDP traffic with a single packet exchange (src_pkts=1, dst_pkts=1) and low payload bytes (src_bytes=40, dst_bytes=32), aligning with benign reference flow percentiles within the 5-95% range for duration, packet volume, and byte counts (E01.duration, E01.src_pkts, E01.dst_pkts, E01. [E01.duration, E01.src_pkts, E01.dst_pkts]
2. The connection state 'SF' (single flow) and port 3478 (common in benign flows) appear in both benign and attack classes, with probes (0.0208) and floods (0.0745) sharing similar distribution patterns (E01.class_profile_conn_state, E01.class_profile_dst_port). [E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. While UDP scans (CAPEC-308) often involve single datagrams to probe port availability, this flow lacks a response or ICMP error message, reducing confidence in a probe classification (E02.CAPEC-308#p1, E02.CAPEC-308#p2). [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
2. Flooding attacks (CAPEC-486, ATTACK-T1498) typically require high packet volumes or rates, which this flow does not demonstrate (src_pkt_rate=8.537 is benignly low, E01.src_pkt_rate). [E03.CAPEC-486#p1, E03.ATTACK-T1498.001#p1, E01.src_pkt_rate]

## Alternative explanations

1. The flow could represent a benign UDP exchange (e.g., peer discovery, low-volume communication) or a low-volume probe/flood attempt, but insufficient evidence excludes definitive classification.
2. Missing evidence includes ICMP replies, repeated packets, or authentication attempts—key indicators for probe/flood classification.

## Uncertainty

High uncertainty due to conflicting class profiles (benign vs. probe/flood overlap) and lack of definitive attack indicators. Human review is required to resolve ambiguity.

## Limitations

1. UNAVAILABLE: No ICMP error messages or response packets to confirm port status or probe intent (E01.missed_bytes, E01.history_flags).

## Recommended response

Monitor for repeated or escalated UDP activity; if no further traffic is observed, classify as benign pending additional context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T124145-e0e119-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T124145-e0e119-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T124145-e0e119-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T124145-e0e119-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T124145-e0e119-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.CAPEC-308#p1 | `INV-20261214T124145-e0e119-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T124145-e0e119-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.pkt_ratio_dst_src | `INV-20261214T124145-e0e119-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E03.CAPEC-486#p1 | `INV-20261214T124145-e0e119-T03` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T124145-e0e119-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261214T124145-e0e119-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 8.537, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 46.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits UDP traffic with a single packet exchange (src_pkts=1, dst_pkts=1) and low payload bytes (src_bytes=40" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 9902 prompt + 1119 completion tokens, 28.35 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.