# Incident report: case C100183

- Investigation ID: `INV-20261214T102748-55b15e` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which occurs in 0.4369 of benign reference flows but also in 0.2824 of bruteforce and 0.4324 of flood flows (E01.class_profile_proto). [E01.class_profile_proto]
2. The destination port 3478 is commonly used in benign flows (53, 443, 3478, 80, 8080) but also appears in probe and flood classes (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The connection state 'SF' (half-open) is present in 0.7175 of benign flows but also in 0.8829 of bruteforce flows, indicating it may be benign or part of a probe attempt (E01.class_profile_conn_state). [E01.class_profile_conn_state]
4. The connection duration (0.1232 seconds) and packet counts (2 packets each way) fall within benign 5-95% ranges, but the low activity suggests it could be a brief probe rather than a sustained flood (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The use of UDP with port 3478 aligns with CAPEC-308 (UDP Scanning), which involves sending datagrams to determine port status, potentially indicating a probe attempt (E02.CAPEC-308#p1). [E02.CAPEC-308#p1, E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state 'SF' (half-open) is typically benign but could indicate a probe attempt if followed by an ICMP response or further activity; however, no such evidence is present (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1, E01.record]

## Alternative explanations

1. The connection could be a benign UDP exchange (e.g., a quick test or partial service query) given the low packet volume and benign percentile values (E01.src_pkts, E01.dst_pkts, E01.duration).
2. The lack of ICMP responses or high-volume traffic rules out a flood attack (E01.missed_bytes, E01.src_pkts, E01.dst_pkts).

## Uncertainty

The evidence conflicts between benign and probe/flood interpretations due to port 3478’s association with both classes and the absence of definitive attack indicators (e.g., ICMP responses, sustained traffic). The connection state 'SF' alone is insufficient to confirm benignity without further context (e.g., follow-up packets or responses).

## Limitations

1. No ICMP responses or follow-up packets to confirm port status or attack intent (E01.missed_bytes).
2. History flags (`hist_orig_D`, `hist_resp_d`) suggest packet exchange but lack context for benign or malicious intent.

## Recommended response

Monitor for follow-up traffic or ICMP responses to confirm intent. If no further activity occurs, classify as benign; otherwise, reassess for probe or flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T102748-55b15e-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T102748-55b15e-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.class_profile_conn_state | `INV-20261214T102748-55b15e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T102748-55b15e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T102748-55b15e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T102748-55b15e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E02.CAPEC-308#p1 | `INV-20261214T102748-55b15e-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T102748-55b15e-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261214T102748-55b15e-T01` | observation | {"record_id": "C100183", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.1232 seconds) and packet counts (2 packets each way) fall within benign 5-95% ranges, but the" (M_magnitude)
  - Unsupported: "The connection state 'SF' (half-open) is typically benign but could indicate a probe attempt if followed by an ICMP resp" (C_class_match)

## Resource use

5 LLM calls, 4 tool calls, 14195 prompt + 1657 completion tokens, 35.92 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.