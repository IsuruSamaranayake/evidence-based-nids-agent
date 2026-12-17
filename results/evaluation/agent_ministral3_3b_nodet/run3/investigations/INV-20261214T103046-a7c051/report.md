# Incident report: case C096842

- Investigation ID: `INV-20261214T103046-a7c051` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection state is SF (source-forked), occurring in 0.7175 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. The destination port 3478 is commonly used for STUN/TURN services, which are typically benign (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The connection duration, packet counts, and byte exchanges are within the benign 5-95% percentile ranges (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The observed UDP connection with SF state aligns with normal STUN/TURN traffic rather than an attack mechanism, supported by Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1, E01.record, E01.benign_share_proto, E01.benign_share_conn_state]
2. While UDP scanning (CAPEC-308) is possible, the lack of ICMP port unreachable responses (E02.CAPEC-308#p1, E02.CAPEC-308#p2) and benign class profile share (E01.class_profile_proto) make a probe attack unlikely. [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.class_profile_proto]

## Alternative explanations

1. A low-volume UDP probe (e.g., a quick STUN/TURN query) is possible but requires further evidence (e.g., ICMP logs or additional packet inspection).

## Uncertainty

The connection could plausibly be a benign STUN/TURN exchange, but insufficient evidence excludes a high-confidence probe or flood attack. Further context (e.g., ICMP responses or deeper packet analysis) would improve certainty.

## Limitations

1. No ICMP port unreachable responses (required for UDP probe detection), limited historical context (hist_len=2).

## Recommended response

Monitor for additional STUN/TURN traffic; no immediate mitigation required unless further suspicious activity is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T103046-a7c051-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_conn_state | `INV-20261214T103046-a7c051-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_dst_port | `INV-20261214T103046-a7c051-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.duration | `INV-20261214T103046-a7c051-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 36.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T103046-a7c051-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T103046-a7c051-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T103046-a7c051-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T103046-a7c051-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261214T103046-a7c051-T01` | observation | {"record_id": "C096842", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E02.CAPEC-308#p1 | `INV-20261214T103046-a7c051-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T103046-a7c051-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_proto | `INV-20261214T103046-a7c051-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 10371 prompt + 1213 completion tokens, 29.79 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.