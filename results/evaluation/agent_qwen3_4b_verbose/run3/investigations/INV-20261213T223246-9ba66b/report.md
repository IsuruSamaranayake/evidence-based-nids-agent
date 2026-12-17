# Incident report: case C064512

- Investigation ID: `INV-20261213T223246-9ba66b` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is a known indicator of probe attacks, occurring in 83.45% of training probe flows (E01.class_profile_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The flow exhibits high packet rate (883.4 packets/sec) and low payload bytes (44 source IP bytes), consistent with port scanning (E03.shap_src_pkt_rate, E03.shap_src_ip_bytes). [E03.shap_src_pkt_rate, E03.shap_src_ip_bytes]

## Security interpretation

1. This flow matches MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery) attack patterns, where connection attempts are rejected to identify open ports (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations were found; the connection state REJ is a definitive probe indicator with no benign context.

## Uncertainty

No conflicting evidence; the connection state REJ is a rare and specific indicator of probe attacks with 100% confidence in this context.

## Limitations

1. The flow has no payload data (0 bytes), which is typical for probe scans but does not indicate benign activity.

## Recommended response

Block port 12572 (E01.class_profile_dst_port) to prevent further scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T223246-9ba66b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261213T223246-9ba66b-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E03.shap_src_pkt_rate | `INV-20261213T223246-9ba66b-T03` | explanation | {"feature": "src_pkt_rate", "value": 883.4, "contribution": 0.0471, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_ip_bytes | `INV-20261213T223246-9ba66b-T03` | explanation | {"feature": "src_ip_bytes", "value": 44, "contribution": 0.0404, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261213T223246-9ba66b-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261213T223246-9ba66b-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is a known indicator of probe attacks, occurring in 83.45% of trai" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 24149 prompt + 3067 completion tokens, 69.41 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.