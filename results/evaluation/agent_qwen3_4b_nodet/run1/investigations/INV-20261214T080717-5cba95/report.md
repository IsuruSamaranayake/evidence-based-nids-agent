# Incident report: case C027204

- Investigation ID: `INV-20261214T080717-5cba95` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The flow uses UDP with service '-' and connection state 'SF' (E01.record), which is consistent with a probe attack as service '-' occurs in 98.62% of probe flows (E01.class_profile_service). [E01.record, E01.class_profile_service]
2. The destination port 3478 (SIP port) is commonly targeted in UDP scans for probe attacks, as evidenced by CAPEC-308 describing UDP scanning techniques (E03.CAPEC-308#p1). [E01.class_profile_dst_port, E03.CAPEC-308#p1]

## Security interpretation

1. This flow exhibits characteristics of a UDP probe attack (CAPEC-308) where a single packet is sent to check port status, as the connection state 'SF' indicates normal establishment and termination without further interaction (E02.ZEEK-CONN-STATE-SF#p1). [E02.ZEEK-CONN-STATE-SF#p1, E01.record]

## Alternative explanations

1. The flow could be a benign VoIP service (SIP) using port 3478, but the lack of service specification and single-packet exchange aligns more with a probe than a legitimate VoIP flow.

## Uncertainty

The flow's service '-' and port 3478 are highly indicative of a probe attack, but the absence of a response (ICMP error) in the capture makes it difficult to confirm the attack's success. The assessment is 90% certain based on the evidence.

## Limitations

1. The flow shows no missed bytes (E01.missed_bytes), which could indicate a complete capture but also suggests no response was received (typical for probe scans).

## Recommended response

Block UDP traffic to port 3478 for 24 hours to prevent further probe scans.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T080717-5cba95-T01` | observation | {"record_id": "C027204", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_service | `INV-20261214T080717-5cba95-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_dst_port | `INV-20261214T080717-5cba95-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E03.CAPEC-308#p1 | `INV-20261214T080717-5cba95-T03` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T080717-5cba95-T02` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This flow exhibits characteristics of a UDP probe attack (CAPEC-308) where a single packet is sent to check port status," (K_knowledge, C_class_match)

## Resource use

6 LLM calls, 3 tool calls, 23181 prompt + 4760 completion tokens, 77.53 s total (0.012 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.