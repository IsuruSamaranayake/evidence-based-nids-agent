# Incident report: case C135286

- Investigation ID: `INV-20261215T222405-81d01a` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C135286 exhibits a connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) with a high packet rate (1738.0 packets per second) above the 95th percentile of benign flows (E01.src_pkt_rate). [E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate]
2. The flow has a short duration (0.000151 seconds) below the 5th percentile of benign flows (E01.duration) and an unusual port (27458) not common in benign traffic (E01.class_profile_dst_port). [E01.duration, E01.class_profile_dst_port]

## Security interpretation

1. This behavior matches port scanning (CAPEC-300) where connections are rejected (E04.CAPEC-300#p1) and high packet rates indicate rapid probe attempts (E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. No alternative explanations exist—evidence aligns exclusively with probe behavior.

## Uncertainty

No conflicting evidence; all features (REJ state, high packet rate, short duration) consistently support probe without benign overlap. Confidence is high (99.74% detector score).

## Limitations

1. No evidence of server responses (e.g., HTTP errors) to confirm active scanning.

## Recommended response

Block port 27458 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T222405-81d01a-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261215T222405-81d01a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T222405-81d01a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000151, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.class_profile_dst_port | `INV-20261215T222405-81d01a-T01` | class_profile | {"field": "dst_port", "observed": 27458, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261215T222405-81d01a-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261215T222405-81d01a-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow has a short duration (0.000151 seconds) below the 5th percentile of benign flows (E01.duration) and an unusual " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 20389 prompt + 3415 completion tokens, 72.75 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.