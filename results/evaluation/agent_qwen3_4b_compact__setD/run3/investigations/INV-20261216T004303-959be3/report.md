# Incident report: case C030875

- Investigation ID: `INV-20261216T004303-959be3` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C030875 exhibits a connection state REJ (rejected) as documented by E05.ZEEK-CONN-STATE-REJ#p1, indicating a connection attempt was rejected by the target. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The flow uses a non-standard destination port 50800 (E01.class_profile_dst_port) which aligns with probe behavior as seen in MITRE CAPEC-300 port scanning techniques. [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (port scanning) where adversaries probe open ports, with the REJ state confirming rejected attempts (E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1). [E04.CAPEC-300#p1, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. Benign flows rarely show REJ states (0.0004 share) and use standard ports (e.g., 53, 443), making this highly atypical for normal traffic.

## Uncertainty

No conflicting evidence; the REJ state and non-standard port are consistent with probe attacks per MITRE CAPEC-300. Confidence: high (99.71% model score).

## Limitations

1. The flow lacks HTTP traffic (http_trans_depth=0), which could indicate a non-HTTP probe (e.g., UDP scan).

## Recommended response

Block port 50800 and monitor for additional scan attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T004303-959be3-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261216T004303-959be3-T01` | class_profile | {"field": "dst_port", "observed": 50800, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261216T004303-959be3-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261216T004303-959be3-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 27129 prompt + 5016 completion tokens, 82.26 s total (0.396 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.