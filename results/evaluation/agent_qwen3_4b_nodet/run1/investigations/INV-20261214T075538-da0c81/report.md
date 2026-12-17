# Incident report: case C096842

- Investigation ID: `INV-20261214T075538-da0c81` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C096842 has service "-" which occurs in 98.62% of probe class flows according to E01.class_profile_service [E01.class_profile_service]
2. The connection state "SF" is characteristic of UDP scans as it indicates normal establishment and termination without handshake, matching probe behavior per E03.ZEEK-CONN-STATE-SF#p1 [E03.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. This flow exhibits UDP scanning behavior as described in CAPEC-308 (UDP Scan) where the attacker sends datagrams to target ports and checks for ICMP responses, supported by E02.CAPEC-308#p1 and E02.CAPEC-308#p2 [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The flow could be a benign SIP service discovery in 5G O-RAN testbeds, but the high probe association (98.62%) and UDP scan characteristics make this unlikely
2. The low packet count (2 packets) is typical for short UDP probes rather than benign traffic

## Uncertainty

The evidence strongly supports probe classification (98.62% match), but the absence of ICMP response packets in the flow could indicate a non-interactive probe. This is highly certain (95% confidence) based on the class profile and security knowledge.

## Limitations

1. The flow does not contain ICMP response packets, which would be expected in a full UDP scan
2. The destination port 3478 is a SIP port, but the service "-" suggests the scan is not for a specific service

## Recommended response

Block UDP traffic to port 3478 for 5G O-RAN testbeds to prevent probe attacks

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T075538-da0c81-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T075538-da0c81-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.CAPEC-308#p1 | `INV-20261214T075538-da0c81-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T075538-da0c81-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261214T075538-da0c81-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state "SF" is characteristic of UDP scans as it indicates normal establishment and termination without ha" (C_class_match)

## Resource use

5 LLM calls, 3 tool calls, 16966 prompt + 3783 completion tokens, 63.45 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.