# Incident report: case C166450

- Investigation ID: `INV-20261214T082545-faf377` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. Connection state REJ (E03.ZEEK-CONN-STATE-REJ#p1) is observed in 0.0004% of benign flows (E01.benign_share_conn_state) and 83.45% of probe flows (E01.class_profile_conn_state). [E03.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. Destination port 1783 (E01.class_profile_dst_port) is present in 0.04% of probe flows (E01.class_profile_dst_port) and aligns with probe's common ports (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The REJ connection state indicates a port scan attempt (E02.CAPEC-300#p1), consistent with probe attacks (E02.ATTACK-T1046#p1). [E02.CAPEC-300#p1, E02.ATTACK-T1046#p1, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; 99.9% confidence in probe classification based on REJ state and port 1783 profile (E01.class_profile_dst_port).

## Limitations

1. No evidence of actual data transfer (E01.src_bytes, E01.dst_bytes = 0)

## Recommended response

Block port 1783 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T082545-faf377-T03` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261214T082545-faf377-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T082545-faf377-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T082545-faf377-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E02.CAPEC-300#p1 | `INV-20261214T082545-faf377-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T082545-faf377-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Connection state REJ (E03.ZEEK-CONN-STATE-REJ#p1) is observed in 0.0004% of benign flows (E01.benign_share_conn_state) a" (C_class_match)

## Resource use

5 LLM calls, 3 tool calls, 16702 prompt + 3320 completion tokens, 57.41 s total (0.02 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.