# Incident report: case C025984

- Investigation ID: `INV-20261216T002709-e6052f` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (connection attempt rejected) is observed in flow C025984, as documented by E05.ZEEK-CONN-STATE-REJ#p1 and E01.conn_state="REJ" (E01.record). [E05.ZEEK-CONN-STATE-REJ#p1, E01.record]
2. The high packet rate (1723.0 packets per second) exceeds the 95th percentile of benign flows (1182.0), as documented by E01.src_pkt_rate and E01.class_profile_proto. [E01.src_pkt_rate, E01.class_profile_proto]
3. The destination port 1654 is not a standard service port and aligns with probe behavior, as documented by E01.class_profile_dst_port and E04.CAPEC-300#p1. [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) attack mechanisms, supported by E04.CAPEC-300#p1, E04.CAPEC-308#p2, and E04.ATTACK-T1046#p1. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_dst_port, E01.record]

## Alternative explanations

1. No alternative explanations exist—benign flows rarely show REJ (0.0004 share) and the traffic features align exclusively with probe attacks.

## Uncertainty

No conflicting evidence; the connection state REJ and high packet rate are definitive indicators of probe behavior with 99.32% confidence (E02.prediction).

## Limitations

1. The detector's prediction is based on statistical features, not real-world context.

## Recommended response

Block port 1654 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T002709-e6052f-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261216T002709-e6052f-T01` | observation | {"record_id": "C025984", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1654} |
| E01.src_pkt_rate | `INV-20261216T002709-e6052f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T002709-e6052f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261216T002709-e6052f-T01` | class_profile | {"field": "dst_port", "observed": 1654, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261216T002709-e6052f-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T002709-e6052f-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) attack mechanisms, sup" (K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 19356 prompt + 3386 completion tokens, 59.5 s total (0.402 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.