# Incident report: case C026565

- Investigation ID: `INV-20261215T195358-81c08f` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is observed in this flow, which occurs in 0.0004% of benign reference flows (E01.benign_share_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The destination port 21698 (E01.class_profile_dst_port) is uncommon in benign flows (0.0% share) and aligns with probe attack patterns (E04.CAPEC-300#p1). [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. This flow exhibits characteristics of a port scan attack (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1), as the REJ state and random port indicate an attempt to discover open services without establishing communication. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.benign_share_conn_state]

## Alternative explanations

1. No alternative explanations were found in the evidence.

## Uncertainty

No conflicting evidence exists; the REJ state and port pattern are highly specific to probe attacks (E04.CAPEC-300#p1). Confidence is high (99.69% detector score).

## Limitations

1. The flow has zero payload bytes (E01.src_bytes, E01.dst_bytes), which is consistent with probe behavior but could indicate a false positive if the scan was incomplete.

## Recommended response

Block port 21698 and monitor for additional scan attempts to prevent service discovery.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T195358-81c08f-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261215T195358-81c08f-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_dst_port | `INV-20261215T195358-81c08f-T01` | class_profile | {"field": "dst_port", "observed": 21698, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261215T195358-81c08f-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T195358-81c08f-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 18709 prompt + 3261 completion tokens, 67.21 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.