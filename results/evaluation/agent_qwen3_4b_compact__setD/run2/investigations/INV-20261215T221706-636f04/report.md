# Incident report: case C049393

- Investigation ID: `INV-20261215T221706-636f04` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C049393 has connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1), indicating a rejected connection attempt as per Zeek documentation. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The flow exhibits a high packet rate (1711.0 packets per second) (E01.src_pkt_rate) and short duration (0.000169 seconds) (E01.duration), both uncommon in benign traffic. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (Port Scanning) and CAPEC-308 (UDP Scan) attack patterns, where REJ states and rapid scans are used to identify open ports (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations were found in the evidence.

## Uncertainty

No conflicting evidence exists; the flow's REJ state and high packet rate are highly indicative of probe behavior (E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state). Confidence is high (99.73% detector score).

## Limitations

1. The evidence does not include network context (e.g., source IP) to confirm the attacker's identity.

## Recommended response

Block port scanning traffic from the source IP to prevent further probes.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T221706-636f04-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261215T221706-636f04-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1711.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T221706-636f04-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000169, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261215T221706-636f04-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261215T221706-636f04-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261215T221706-636f04-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T221706-636f04-T01` | class_profile | {"field": "dst_port", "observed": 2288, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits a high packet rate (1711.0 packets per second) (E01.src_pkt_rate) and short duration (0.000169 seconds" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 26269 prompt + 3956 completion tokens, 83.64 s total (0.409 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.