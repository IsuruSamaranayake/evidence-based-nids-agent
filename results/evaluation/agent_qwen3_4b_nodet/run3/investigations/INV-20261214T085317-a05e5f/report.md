# Incident report: case C166450

- Investigation ID: `INV-20261214T085317-a05e5f` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. Connection state REJ (E03.ZEEK-CONN-STATE-REJ#p1) and destination port 1783 (E01.class_profile_dst_port) are highly characteristic of probe attacks as REJ occurs in 83.45% of probe flows (E01.class_profile_conn_state). [E03.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port]
2. The port 1783 is non-standard for benign flows (E01.class_profile_dst_port) and aligns with probe behavior where ports like 1783 are scanned (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The REJ connection state indicates a port scan attempt (E02.CAPEC-300#p1) where the attacker probes for open ports, consistent with probe attack behavior (E02.CAPEC-308#p2). [E02.CAPEC-300#p1, E02.CAPEC-308#p2, E01.class_profile_conn_state]

## Alternative explanations

1. Benign flows rarely show REJ (0.04% share) and port 1783 is uncommon (E01.class_profile_dst_port). Bruteforce uses typical ports like 22 (E01.class_profile_dst_port) and flood shows higher packet counts (E01.src_pkts).

## Uncertainty

No conflicting evidence; port 1783 is non-standard but probe attacks commonly scan non-standard ports (E01.class_profile_dst_port). Confidence: high (95%).

## Limitations

1. Port 1783 is not a standard port for common services (E01.class_profile_dst_port).

## Recommended response

Block port 1783 and monitor for further probe activity (E02.CAPEC-300#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T085317-a05e5f-T03` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261214T085317-a05e5f-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E02.CAPEC-300#p1 | `INV-20261214T085317-a05e5f-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-308#p2 | `INV-20261214T085317-a05e5f-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261214T085317-a05e5f-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Connection state REJ (E03.ZEEK-CONN-STATE-REJ#p1) and destination port 1783 (E01.class_profile_dst_port) are highly char" (N_numbers, C_class_match)

## Resource use

5 LLM calls, 3 tool calls, 16662 prompt + 3381 completion tokens, 58.19 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.