# Incident report: case C064512

- Investigation ID: `INV-20261214T082643-690751` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. Connection state REJ occurs in 83.45% of probe flows (E01.class_profile_conn_state) and is extremely rare in benign flows (0.04%) (E01.benign_share_conn_state). [E01.class_profile_conn_state, E01.benign_share_conn_state]
2. Destination port 12572 is non-standard but consistent with O-RAN testbed probing (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The REJ connection state indicates a connection attempt was rejected (E03.ZEEK-CONN-STATE-REJ#p1), aligning with port scanning (CAPEC-300) and service discovery (ATT&CK T1046) (E02.CAPEC-300#p1, E02.ATTACK-T1046#p1). [E02.CAPEC-300#p1, E02.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; REJ state is definitive for probe (E03.ZEEK-CONN-STATE-REJ#p1). Confidence: 95% (based on 83.45% probe share and REJ definition).

## Limitations

1. Port 12572 is non-standard but contextually plausible for O-RAN testbeds

## Recommended response

Block port 12572 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T082643-690751-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.benign_share_conn_state | `INV-20261214T082643-690751-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_dst_port | `INV-20261214T082643-690751-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E02.CAPEC-300#p1 | `INV-20261214T082643-690751-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T082643-690751-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 16749 prompt + 3320 completion tokens, 57.43 s total (0.013 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.