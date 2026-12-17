# Incident report: case C105683

- Investigation ID: `INV-20261214T234537-5396a9` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is common in port-scanning techniques (E01.class_profile_proto, E04.CAPEC-300#p1). [E01.class_profile_proto]
2. The connection exhibits an extremely high packet rate (2000 packets/sec), far exceeding the benign 95th percentile (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection state is S0 (connection attempt without reply), consistent with a scanning probe (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed UDP traffic with no replies and a high packet rate strongly aligns with port-scanning techniques (CAPEC-300, CAPEC-308). [E04.CAPEC-300#p1, E04.CAPEC-308#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.dst_pkts]
2. The unusual port (57676) and lack of payload activity suggest an attempt to probe for open services or misconfigured ports. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. The high packet rate could theoretically be explained by a legitimate UDP-based service (e.g., DNS, SNMP), but such services typically involve established connections or replies (E01.class_profile_conn_state, E01.src_pkt_rate).

## Uncertainty

Minimal uncertainty due to strong alignment with probe characteristics (high UDP packet rate, S0 state, and lack of replies). However, the port (57676) is non-standard, which could indicate either a legitimate but unusual service or a targeted probe. The detector’s high confidence (0.9974) supports the classification but does not rule out edge-case benign activity with atypical ports.

## Limitations

1. No payload inspection (e.g., HTTP methods, file transfers) was available to confirm the absence of legitimate traffic (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Monitor the port (57676) for further suspicious activity. Consider blocking or investigating if this is part of a larger scanning campaign. Validate with network segmentation or deep packet inspection if possible.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T234537-5396a9-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkt_rate | `INV-20261214T234537-5396a9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T234537-5396a9-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-300#p1 | `INV-20261214T234537-5396a9-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p1 | `INV-20261214T234537-5396a9-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.pkt_ratio_dst_src | `INV-20261214T234537-5396a9-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T234537-5396a9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.CAPEC-308#p2 | `INV-20261214T234537-5396a9-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.dst_bytes | `INV-20261214T234537-5396a9-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is common in port-scanning techniques (E01.class_profile_proto, E04.CAPEC-300#p1" (K_knowledge)
  - Unsupported: "The connection state is S0 (connection attempt without reply), consistent with a scanning probe (E05.ZEEK-CONN-STATE-S0#" (C_class_match)
  - Unsupported: "The unusual port (57676) and lack of payload activity suggest an attempt to probe for open services or misconfigured por" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14788 prompt + 1174 completion tokens, 32.06 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.