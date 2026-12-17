# Incident report: case C213396

- Investigation ID: `INV-20261214T082019-b53009` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C213396 shows UDP service "-" with 98.62% share in probe class profiles (E01.class_profile_service). [E01.class_profile_service]
2. Port 3478 is a common target in probe class training flows (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. This behavior aligns with UDP scanning (CAPEC-308) where adversaries send datagrams to check port status (E02.CAPEC-308#p1, E02.CAPEC-308#p2). [E02.CAPEC-308#p1, E02.CAPEC-308#p2, E01.class_profile_dst_port]

## Alternative explanations

1. Bruteforce has 88.29% share for connection state "SF" but service "-" is 98.62% in probe (E01.class_profile_service).

## Uncertainty

Low packet counts (1 each direction) suggest a quick probe scan, but the single packet may be a valid UDP scan (E02.CAPEC-308#p2). Confidence: high (95%).

## Limitations

1. No HTTP traffic observed (http_trans_depth=0) rules out web class (E01.http_trans_depth).

## Recommended response

Block UDP port 3478 for probe traffic (E01.class_profile_dst_port).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T082019-b53009-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_dst_port | `INV-20261214T082019-b53009-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.CAPEC-308#p1 | `INV-20261214T082019-b53009-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.CAPEC-308#p2 | `INV-20261214T082019-b53009-T02` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 16477 prompt + 3140 completion tokens, 56.23 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.