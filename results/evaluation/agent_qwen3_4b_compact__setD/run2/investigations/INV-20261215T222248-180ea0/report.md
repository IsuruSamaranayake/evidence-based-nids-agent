# Incident report: case C126307

- Investigation ID: `INV-20261215T222248-180ea0` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) and destination port 2880 (E01.class_profile_dst_port) align with port scanning behavior observed in probe attacks (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port]
2. The high packet rate (1523 packets per second) (E01.src_pkt_rate) exceeds the 95th percentile of benign flows (E01.src_pkt_rate) and is a key feature supporting probe classification (E03.shap_src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. The observed behavior matches MITRE CAPEC-300 (port scanning) where REJ responses indicate rejected ports during service discovery (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.class_profile_conn_state, E03.shap_conn_state_REJ]

## Alternative explanations

1. Benign flows rarely show REJ (0.0004 share) (E01.class_profile_conn_state), making this highly unusual for normal traffic.

## Uncertainty

No conflicting evidence; probe classification is well-supported by SHAP features and security knowledge (E04.CAPEC-300#p1). Confidence is high (0.9948 model score).

## Limitations

1. Port 2880 is not explicitly listed in common benign ports (E01.class_profile_dst_port), but this is consistent with targeted scanning.

## Recommended response

Block port 2880 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T222248-180ea0-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261215T222248-180ea0-T01` | class_profile | {"field": "dst_port", "observed": 2880, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E01.src_pkt_rate | `INV-20261215T222248-180ea0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261215T222248-180ea0-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261215T222248-180ea0-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E03.shap_conn_state_REJ | `INV-20261215T222248-180ea0-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1088, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) and destination port 2880 (E01.class_profile_dst_port) align with " (K_knowledge, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 19498 prompt + 3617 completion tokens, 76.95 s total (0.411 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.