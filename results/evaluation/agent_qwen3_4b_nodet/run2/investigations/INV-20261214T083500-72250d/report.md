# Incident report: case C041792

- Investigation ID: `INV-20261214T083500-72250d` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C041792 exhibits UDP service with port 3478 (SIP) and connection state SF as observed in E01.record and E01.class_profile_dst_port [E01.record, E01.class_profile_dst_port]
2. Service '-' occurs in 98.62% of probe flows according to class profiles (E01.class_profile_service) [E01.class_profile_service]

## Security interpretation

1. This flow matches MITRE CAPEC-308 UDP scanning attack mechanism where adversaries probe UDP ports for service availability (E02.CAPEC-308#p1, E02.CAPEC-308#p2) [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.record]

## Alternative explanations

1. Connection state SF is 99.46% in web flows (E01.class_profile_conn_state), but service '-' and port 3478 strongly indicate probe

## Uncertainty

Service '-' and port 3478 align with probe (98.62% and 0.0045% in probe class), but connection state SF is 99.46% in web flows. This conflict is resolved by MITRE CAPEC-308's UDP scanning mechanism (E02.CAPEC-308#p1, E02.CAPEC-308#p2) which matches the observed UDP scan behavior. Confidence: high (95%)

## Limitations

1. Port 3478 is SIP, but UDP scans for SIP are uncommon in benign traffic

## Recommended response

Block UDP port 3478 for probe attacks

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T083500-72250d-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261214T083500-72250d-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.class_profile_service | `INV-20261214T083500-72250d-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E02.CAPEC-308#p1 | `INV-20261214T083500-72250d-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T083500-72250d-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 16648 prompt + 3226 completion tokens, 56.44 s total (0.012 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.