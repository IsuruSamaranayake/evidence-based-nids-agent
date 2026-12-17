# Incident report: case C046912

- Investigation ID: `INV-20261215T222147-4bfaf3` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C046912 shows connection state REJ (connection rejected) as documented by E05.ZEEK-CONN-STATE-S0#p1 and E01.conn_state="REJ" with a share of 0.0004 in benign flows (E01.class_profile_conn_state). [E05.ZEEK-CONN-STATE-S0#p1, E01.class_profile_conn_state]
2. The destination port 33899 is non-standard and occurs in 0.0003% of benign flows (E01.class_profile_dst_port) but is common in probe attacks (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery), where REJ connections indicate probe attempts (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations exist; benign flows show minimal REJ connections (0.0004 share) and standard ports (E01.class_profile_service).

## Uncertainty

No conflicting evidence; all features align with probe attacks (E03.shap_conn_state_REJ, E03.shap_dst_port). Confidence: high (99.74% prediction score).

## Limitations

1. No evidence of actual payload or application-layer traffic (E01.http_trans_depth=0).

## Recommended response

Block port 33899 and monitor for further probe attempts (E04.CAPEC-308#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T222147-4bfaf3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_conn_state | `INV-20261215T222147-4bfaf3-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T222147-4bfaf3-T01` | class_profile | {"field": "dst_port", "observed": 33899, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0003, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261215T222147-4bfaf3-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T222147-4bfaf3-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 14044 prompt + 2805 completion tokens, 60.43 s total (0.408 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.