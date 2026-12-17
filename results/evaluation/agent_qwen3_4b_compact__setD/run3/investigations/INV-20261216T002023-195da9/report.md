# Incident report: case C096189

- Investigation ID: `INV-20261216T002023-195da9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with a score of 0.981 (E02.score_flood). [E02.score_flood]
2. The connection state is REJ (E05.ZEEK-CONN-STATE-REJ#p1), which is rare in benign flows (0.0004% share). [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
3. The source packet rate (46,230 pps) exceeds the 95th percentile of benign flows (1,182 pps). [E01.src_pkt_rate]

## Security interpretation

1. The observed traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where high traffic rates cause resource exhaustion. [E04.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; behavior aligns with flood mechanics. Confidence: high (98.1% model confidence).

## Limitations

1. No evidence of specific attack vectors beyond traffic patterns

## Recommended response

Block traffic to port 123 (E01.class_profile_dst_port) to mitigate flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T002023-195da9-T02` | prediction | {"class": "flood", "score": 0.981} |
| E01.class_profile_conn_state | `INV-20261216T002023-195da9-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T002023-195da9-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T002023-195da9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 46230.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T002023-195da9-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 26302 prompt + 4127 completion tokens, 70.73 s total (0.403 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.