# Incident report: case C096842

- Investigation ID: `INV-20261214T100532-b9fe4b` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows but is more common in probe (0.1257) and flood (0.4324) classes according to class-profile evidence (E01.class_profile_proto). [E01.class_profile_proto]
2. The destination port 3478 is commonly associated with STUN/ICE protocols but also appears in probe (0.0045) and flood (0.025) classes, with benign flows showing a higher occurrence (0.1256) (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed connection state 'SF' (indicating normal establishment and termination) and the low packet count (2 packets) align with a single UDP probe attempt, as documented in CAPEC-308 (UDP Scan) (E01.record, E04.ZEEK-CONN-STATE-SF#p1, E02.CAPEC-308#p1). [E02.CAPEC-308#p1, E01.record, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The low packet count and benign percentile ranges for most features (e.g., duration, packet rates) suggest a benign STUN/ICE query, but the service type '-' and port 3478 are atypical for typical VoIP traffic and more indicative of a probe (E01.src_pkts, E01.dst_pkts, E01.class_profile_service)

## Uncertainty

The decision is uncertain due to conflicting evidence: while the connection state 'SF' and low packet count align with benign behavior, the service type '-' and port 3478 strongly resemble a probe attempt. Missing evidence includes the absence of an ICMP response (which would confirm a closed port) and no additional context about the broader network activity (E01.missed_bytes, E01.history_flags).

## Limitations

1. Insufficient evidence for ICMP response confirmation (E01.missed_bytes = 0), which could validate or refute probe intent.

## Recommended response

Monitor the port 3478 for repeated or sustained UDP traffic and correlate with other network events to confirm probe activity. If confirmed, implement firewall rules to restrict or block UDP traffic to port 3478 unless explicitly authorized.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T100532-b9fe4b-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T100532-b9fe4b-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.CAPEC-308#p1 | `INV-20261214T100532-b9fe4b-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.record | `INV-20261214T100532-b9fe4b-T01` | observation | {"record_id": "C096842", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.src_pkts | `INV-20261214T100532-b9fe4b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T100532-b9fe4b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed connection state 'SF' (indicating normal establishment and termination) and the low packet count (2 packets" (M_magnitude)

## Resource use

4 LLM calls, 4 tool calls, 10757 prompt + 1506 completion tokens, 32.63 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.