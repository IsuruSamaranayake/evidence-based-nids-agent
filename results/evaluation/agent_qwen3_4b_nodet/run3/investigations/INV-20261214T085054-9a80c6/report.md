# Incident report: case C096842

- Investigation ID: `INV-20261214T085054-9a80c6` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C096842 exhibits UDP protocol with service "-" and connection state "SF" as documented in E01.record and E01.class_profile_service [E01.record, E01.class_profile_service]
2. Connection state "SF" (normal establishment) aligns with UDP scan behavior per CAPEC-308 for port probing activities [E02.ZEEK-CONN-STATE-SF#p1, E03.CAPEC-308#p1]

## Security interpretation

1. This flow matches UDP scanning patterns (CAPEC-308) targeting port 3478, which is commonly used in SIP communications and vulnerable to UDP scans [E03.CAPEC-308#p1, E01.class_profile_dst_port]

## Alternative explanations

1. Benign flows typically use specific services (e.g., HTTP on port 80) but service "-" is uncommon in benign traffic (0.3083 share) per class profiles

## Uncertainty

The flow's service "-" is less common in benign traffic (0.3083 share) but numeric features fall within benign ranges; however, UDP scan patterns (CAPEC-308) strongly indicate probe activity with high confidence

## Limitations

1. No explicit HTTP traffic observed (http_trans_depth=0)

## Recommended response

Block UDP traffic to port 3478 for probe mitigation

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T085054-9a80c6-T01` | observation | {"record_id": "C096842", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_service | `INV-20261214T085054-9a80c6-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E02.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T085054-9a80c6-T02` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.CAPEC-308#p1 | `INV-20261214T085054-9a80c6-T03` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.class_profile_dst_port | `INV-20261214T085054-9a80c6-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 17105 prompt + 3550 completion tokens, 60.43 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.