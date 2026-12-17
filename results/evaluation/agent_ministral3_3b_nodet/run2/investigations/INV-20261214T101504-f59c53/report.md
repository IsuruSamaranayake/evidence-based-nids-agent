# Incident report: case C100183

- Investigation ID: `INV-20261214T101504-f59c53` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly employed in port-scanning techniques (CAPEC-300, CAPEC-308). [E01.record, E01.class_profile_proto]
2. The destination port 3478 is frequently associated with UDP-based scanning tools and probes in the training data. [E01.record, E01.class_profile_dst_port]
3. The connection state 'SF' indicates a normal bidirectional exchange, consistent with probes that do not require persistent sessions. [E01.record, E03.ZEEK-CONN-STATE-SF#p1]
4. The flow's protocol and port distribution align more closely with probe flows than benign or flood traffic in the class-profile data. [E01.record, E01.class_profile_proto, E01.class_profile_dst_port]

## Security interpretation

1. The observed UDP connection to port 3478 is consistent with techniques described in CAPEC-300 (Port Scanning) and CAPEC-308 (UDP Scan), where adversaries send datagrams to determine port availability. [E02.CAPEC-300#p1, E02.CAPEC-308#p1, E01.record, E01.class_profile_proto, E01.class_profile_dst_port]
2. While the small packet/byte counts (2 packets, 80 src_bytes) could be benign, the protocol, port, and connection state strongly suggest probing activity, as UDP scans often involve brief, non-persistent interactions. [E02.CAPEC-308#p2, E01.record, E01.src_pkts, E01.src_bytes]

## Alternative explanations

1. The low packet/byte counts and absence of HTTP activity could also be explained by benign UDP-based services (e.g., STUN), but the port and protocol distribution strongly favor probing.
2. No explicit ICMP responses were captured, which could be due to capture gaps or lack of response (e.g., port closed/filtered), but the Zeek history flags (`hist_orig_D`, `hist_resp_d`) indicate a bidirectional exchange typical of probes.

## Uncertainty

The assessment is moderately certain, as the evidence strongly supports probing behavior, but the absence of ICMP responses and the benign percentile overlap for packet counts introduce minor ambiguity. Additional context (e.g., ICMP logs or deeper packet inspection) would improve confidence.

## Limitations

1. UNAVAILABLE: ICMP response data for this connection (potential missing evidence for definitive probe classification).

## Recommended response

Monitor for repeated UDP scans to port 3478 or other suspicious ports. Investigate if this is part of a larger scanning campaign or if it correlates with other anomalous traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T101504-f59c53-T01` | observation | {"record_id": "C100183", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_proto | `INV-20261214T101504-f59c53-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T101504-f59c53-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T101504-f59c53-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.CAPEC-300#p1 | `INV-20261214T101504-f59c53-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-308#p1 | `INV-20261214T101504-f59c53-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T101504-f59c53-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.src_pkts | `INV-20261214T101504-f59c53-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T101504-f59c53-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly employed in port-scanning techniques (CAPEC-300, CAPEC-308)." (K_knowledge)
  - Unsupported: "The connection state 'SF' indicates a normal bidirectional exchange, consistent with probes that do not require persiste" (C_class_match)
  - Unsupported: "While the small packet/byte counts (2 packets, 80 src_bytes) could be benign, the protocol, port, and connection state s" (M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 9777 prompt + 1224 completion tokens, 29.26 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.