# Incident report: case C213396

- Investigation ID: `INV-20261214T102824-292be9` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection state 'SF' occurs in 0.7175 of benign reference flows (E01.benign_share_conn_state), indicating a normal half-open connection pattern. [E01.benign_share_conn_state]
3. The port 3478, while commonly associated with probes, also appears in benign STUN/TURN traffic (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The flow duration (0.2865 seconds) and packet counts (1 src_pkt, 1 dst_pkt) fall within benign 5-95% ranges (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The single-packet exchange and benign protocol/state distribution suggest this is likely a benign STUN/TURN request rather than a flood or probe, though port 3478 is historically used in probes (E01.class_profile_dst_port, E03.CAPEC-308#p1). [E03.CAPEC-308#p1, E01.class_profile_dst_port]

## Alternative explanations

1. The flow could be a benign one-off UDP exchange (e.g., STUN/TURN) or a rare probe attempt, but insufficient evidence excludes sustained malicious activity.
2. The lack of repeated packets or ICMP responses (E01.missed_bytes = 0) reduces likelihood of a probe or flood attack.

## Uncertainty

Conflicting evidence exists: port 3478 is benign for STUN/TURN but historically used in probes (E01.class_profile_dst_port). The single-packet nature and benign metrics reduce suspicion but do not rule out a benign STUN/TURN request. Additional context (e.g., repeated traffic) would improve certainty.

## Limitations

1. No ICMP responses or repeated packets to confirm probe intent (E01.missed_bytes = 0).
2. No HTTP/TCP traffic to rule out web-related benign activity.

## Recommended response

Monitor for repeated or sustained UDP traffic on port 3478 to confirm benign status or escalate if additional malicious patterns emerge.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T102824-292be9-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_conn_state | `INV-20261214T102824-292be9-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_dst_port | `INV-20261214T102824-292be9-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.duration | `INV-20261214T102824-292be9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2865, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T102824-292be9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T102824-292be9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E03.CAPEC-308#p1 | `INV-20261214T102824-292be9-T03` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 14620 prompt + 1515 completion tokens, 34.96 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.