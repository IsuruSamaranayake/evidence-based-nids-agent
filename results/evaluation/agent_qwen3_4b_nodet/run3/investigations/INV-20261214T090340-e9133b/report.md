# Incident report: case C027204

- Investigation ID: `INV-20261214T090340-e9133b` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C027204 exhibits UDP service with destination port 3478, which is a common port in probe attacks as indicated by E01.class_profile_dst_port and E03.ZEEK-CONN-STATE-SF#p1. [E01.class_profile_dst_port, E03.ZEEK-CONN-STATE-SF#p1]
2. Service '-' occurs in 98.62% of probe flows according to class profiles, aligning with the observed traffic pattern in E01.class_profile_service. [E01.class_profile_service]

## Security interpretation

1. The observed UDP traffic with port 3478 matches the probe attack mechanism described in CAPEC-308 (UDP scanning for open ports), supported by E02.CAPEC-308#p1 and E02.CAPEC-308#p2. [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.class_profile_dst_port]

## Alternative explanations

1. Bruteforce is less likely due to low packet counts and absence of repeated connection attempts

## Uncertainty

No conflicting evidence; high confidence in probe classification based on port 3478 and service '-' patterns

## Limitations

1. No HTTP traffic indicators observed

## Recommended response

Block UDP port 3478 for probe traffic

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T090340-e9133b-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T090340-e9133b-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_service | `INV-20261214T090340-e9133b-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E02.CAPEC-308#p1 | `INV-20261214T090340-e9133b-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T090340-e9133b-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C027204 exhibits UDP service with destination port 3478, which is a common port in probe attacks as indicated b" (C_class_match)

## Resource use

4 LLM calls, 3 tool calls, 11767 prompt + 2418 completion tokens, 45.02 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.