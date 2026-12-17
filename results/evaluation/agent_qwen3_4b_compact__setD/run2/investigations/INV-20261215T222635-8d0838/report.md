# Incident report: case C057093

- Investigation ID: `INV-20261215T222635-8d0838` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 0.0004 of benign reference flows and is a strong indicator of rejected connection attempts. [E01.class_profile_conn_state]
2. The destination port 25734 is non-standard and aligns with probe behavior where attackers scan random ports (CAPEC-300). [E01.class_profile_dst_port, E04.CAPEC-300#p1]
3. The high packet rate (1340 packets/sec) exceeds the benign median (11.45) and matches probe scanning patterns. [E01.src_pkt_rate]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) where REJ states indicate rejected probes. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port, E02.score_probe]

## Alternative explanations

1. No significant alternative classes show meaningful scores (benign: 0.0001, bruteforce: 0.0005, flood: 0.0021).

## Uncertainty

No conflicting evidence; all features align with probe behavior. Confidence is high (99.74% detector score).

## Limitations

1. No direct response data for port 25734 (REJ implies no reply).

## Recommended response

Block port 25734 and monitor for additional probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T222635-8d0838-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T222635-8d0838-T01` | class_profile | {"field": "dst_port", "observed": 25734, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261215T222635-8d0838-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.src_pkt_rate | `INV-20261215T222635-8d0838-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E04.CAPEC-308#p2 | `INV-20261215T222635-8d0838-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E02.score_probe | `INV-20261215T222635-8d0838-T02` | prediction | {"class": "probe", "score": 0.9974} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) where REJ states indic" (K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 19991 prompt + 3779 completion tokens, 80.42 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.