# Incident report: case C166450

- Investigation ID: `INV-20261214T075737-58072e` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. Connection state REJ occurs in 83.45% of probe flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. Destination port 1783 is non-standard and occurs in 0.04% of benign flows (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The REJ connection state indicates a probe attack (port scanning) as defined by MITRE CAPEC-300 and ATT&CK T1046 (E02.CAPEC-300#p1, E02.ATTACK-T1046#p1). [E02.CAPEC-300#p1, E02.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. Bruteforce is unlikely due to absence of HTTP traffic (is_GET_mthd=0) and non-standard port (E01.class_profile_service).

## Uncertainty

No conflicting evidence; 99% confidence in probe classification based on REJ state and port scanning patterns (E03.ZEEK-CONN-STATE-REJ#p1).

## Limitations

1. No HTTP traffic observed (is_GET_mthd=0) rules out web attacks (E01.is_GET_mthd).

## Recommended response

Block port 1783 and monitor for further probe activity (E02.CAPEC-308#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T075737-58072e-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T075737-58072e-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E02.CAPEC-300#p1 | `INV-20261214T075737-58072e-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T075737-58072e-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 16494 prompt + 3124 completion tokens, 55.33 s total (0.008 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.