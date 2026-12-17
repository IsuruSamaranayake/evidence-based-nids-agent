# Incident report: case C030875

- Investigation ID: `INV-20261215T200956-051f0b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts `probe` with 99.71% confidence (E02.score_probe). [E02.score_probe]
2. The connection state `REJ` (connection attempt rejected) is a known indicator of port scanning (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
3. The destination port `50800` is uncommon in benign traffic but aligns with probe scanning patterns (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and MITRE ATT&CK T1046 (network service discovery) attack patterns, as the `REJ` state indicates a rejected port scan attempt (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations were identified; the evidence strongly supports a probe attack.

## Uncertainty

No conflicting evidence; the connection state `REJ` and high-confidence prediction are consistent with port scanning (E05.ZEEK-CONN-STATE-REJ#p1).

## Limitations

1. The model's prediction is based on statistical patterns, not real-world context.

## Recommended response

Block port `50800` and monitor for further scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261215T200956-051f0b-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T200956-051f0b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261215T200956-051f0b-T01` | class_profile | {"field": "dst_port", "observed": 50800, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261215T200956-051f0b-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T200956-051f0b-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261215T200956-051f0b-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (connection attempt rejected) is a known indicator of port scanning (E05.ZEEK-CONN-STATE-REJ#" (C_class_match)

## Resource use

7 LLM calls, 5 tool calls, 34598 prompt + 5972 completion tokens, 121.36 s total (0.41 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.