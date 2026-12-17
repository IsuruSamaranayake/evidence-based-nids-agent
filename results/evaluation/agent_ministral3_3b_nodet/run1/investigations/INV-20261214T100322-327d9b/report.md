# Incident report: case C100183

- Investigation ID: `INV-20261214T100322-327d9b` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto) and port 3478, commonly associated with STUN/TURN or peer-to-peer protocols, though benign flows also use this port (E01.class_profile_dst_port). [E01.benign_share_proto, E01.class_profile_dst_port]
2. The connection state 'SF' (half-open) and short duration (0.1232 seconds) align with benign UDP traffic patterns, occurring in 0.7175 of benign flows (E01.benign_share_conn_state). [E01.benign_share_conn_state, E01.duration]
3. The packet and byte counts (2 packets, 136 bytes total) are within benign 5-95% ranges for both originator and responder (E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes]

## Security interpretation

1. The observed connection behavior is consistent with benign UDP traffic, given the low packet volume and typical half-open state for non-attack traffic. [E02.CAPEC-300#p1, E02.CAPEC-308#p1, E01.benign_share_proto, E01.benign_share_conn_state, E01.src_pkts]

## Alternative explanations

1. The low packet counts and benign percentile for packet size suggest a benign interaction, but the port 3478 and half-open state could theoretically align with a probe attempt (CAPEC-300, CAPEC-308). However, the lack of high-volume traffic or ICMP responses (E01.missed_bytes) reduces suspicion.
2. Flooding behavior (CAPEC-486, ATT&CK T1498) would require significantly higher packet volumes, which are not observed here (E01.src_pkts, E01.dst_pkts).

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection is benign in most metrics, the port 3478 and half-open state could theoretically indicate a probe or scan attempt. However, the low packet/byte counts and benign percentile for these metrics make a definitive attack classification difficult. Additional evidence (e.g., ICMP responses, higher volume) would be required for stronger confidence.

## Limitations

1. E01.src_pkts
2. E01.dst_pkts

## Recommended response

Monitor the connection for additional traffic patterns or escalate if further suspicious activity (e.g., repeated probes, higher volume) is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T100322-327d9b-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261214T100322-327d9b-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.benign_share_conn_state | `INV-20261214T100322-327d9b-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T100322-327d9b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T100322-327d9b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T100322-327d9b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T100322-327d9b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 136, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 25.7, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T100322-327d9b-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 120, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 18.6, "position": "within benign 5-95% range"} |
| E02.CAPEC-300#p1 | `INV-20261214T100322-327d9b-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-308#p1 | `INV-20261214T100322-327d9b-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 3 tool calls, 10022 prompt + 1229 completion tokens, 29.52 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.