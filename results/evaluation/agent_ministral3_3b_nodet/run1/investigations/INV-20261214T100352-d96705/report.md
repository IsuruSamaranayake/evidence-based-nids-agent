# Incident report: case C213396

- Investigation ID: `INV-20261214T100352-d96705` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which occurs in 0.4369 of benign reference flows but also aligns with common flood and probe behaviors (0.4324 and 0.1257, respectively). [E01.record, E01.benign_share_proto, E01.class_profile_proto]
2. The connection state 'SF' (half-open) occurs in 0.7175 of benign flows but is also common in both flood (0.8829) and probe (0.9862) classes, indicating potential ambiguity. [E01.record, E01.benign_share_conn_state, E01.class_profile_conn_state]

## Security interpretation

1. The observed single-packet exchange (src_pkts=1, dst_pkts=1) is consistent with benign UDP traffic (e.g., STUN/TURN) but insufficient to rule out a low-volume flood or probe attempt. [E02.CAPEC-486#p1, E03.CAPEC-308#p1, E01.src_pkts, E01.dst_pkts, E01.class_profile_dst_port]
2. The port 3478 is commonly used for benign services (e.g., STUN/TURN) but also a potential target for UDP floods or probes, though the lack of additional packets or replies weakens the attack hypothesis. [E02.ATTACK-T1498.001#p1, E03.CAPEC-308#p2, E01.class_profile_dst_port]

## Alternative explanations

1. Benign use (e.g., STUN/TURN or Icedia streaming) is plausible given UDP, SF, and port 3478.
2. Low-volume UDP flood or probe attempt is possible but lacks sufficient evidence (e.g., ICMP replies, higher packet volume).

## Uncertainty

The assessment is uncertain due to conflicting evidence: benign use cases (e.g., STUN/TURN) and attack hypotheses (e.g., low-volume flood/probe) share overlapping characteristics (UDP, SF, single-packet exchange). Missing evidence (e.g., ICMP responses, additional packets) prevents definitive classification. The observed packet volume (1 packet per side) is insufficient to confirm a flood or probe, but also insufficient to rule out benign activity definitively.

## Limitations

1. Missing ICMP responses or additional packets in the capture.
2. No HTTP activity or authentication context provided.

## Recommended response

Monitor for additional packets or ICMP replies. If further traffic (e.g., repeated UDP packets or replies) is observed, reassess the classification. For benign use cases (e.g., STUN/TURN), no immediate action is required. For potential low-volume attacks, consider logging or alerting if suspicious patterns emerge.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T100352-d96705-T01` | observation | {"record_id": "C213396", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T100352-d96705-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261214T100352-d96705-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.benign_share_conn_state | `INV-20261214T100352-d96705-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T100352-d96705-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.CAPEC-486#p1 | `INV-20261214T100352-d96705-T02` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.CAPEC-308#p1 | `INV-20261214T100352-d96705-T03` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.src_pkts | `INV-20261214T100352-d96705-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T100352-d96705-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T100352-d96705-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.ATTACK-T1498.001#p1 | `INV-20261214T100352-d96705-T02` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.CAPEC-308#p2 | `INV-20261214T100352-d96705-T03` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed single-packet exchange (src_pkts=1, dst_pkts=1) is consistent with benign UDP traffic (e.g., STUN/TURN) but" (M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 10655 prompt + 1876 completion tokens, 35.42 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.