# Incident report: case C135286

- Investigation ID: `INV-20261216T003902-6a72cb` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (connection attempt rejected) is observed in this flow with a share of 0.0004 in benign reference flows, indicating unusual behavior for legitimate traffic. [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The source packet rate of 1738.0 packets per second exceeds the benign 95th percentile (96.2%) and aligns with probe attack characteristics. [E01.src_pkt_rate, E01.class_profile_proto]

## Security interpretation

1. This flow exhibits characteristics of a port scan attack (MITRE CAPEC-300) where the connection attempt is rejected by the target, consistent with probing for open ports. [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state, E02.score_probe]

## Alternative explanations

1. The high packet rate could be a legitimate network event, but the combination with REJ state and low benign share strongly indicates an attack.

## Uncertainty

No conflicting evidence; the flow's characteristics (REJ state, high packet rate) are consistent with probe attacks per security knowledge and detector predictions. Confidence is high (99.74% model score).

## Limitations

1. The service field is '-' (unknown), which may indicate a generic scan but does not contradict probe behavior.

## Recommended response

Block the source IP address and monitor for further port scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T003902-6a72cb-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003902-6a72cb-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T003902-6a72cb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T003902-6a72cb-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.CAPEC-300#p1 | `INV-20261216T003902-6a72cb-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.score_probe | `INV-20261216T003902-6a72cb-T02` | prediction | {"class": "probe", "score": 0.9974} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 14523 prompt + 3277 completion tokens, 55.87 s total (0.408 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.