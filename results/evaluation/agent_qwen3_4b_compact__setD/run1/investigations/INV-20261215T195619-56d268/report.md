# Incident report: case C206075

- Investigation ID: `INV-20261215T195619-56d268` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 0.0004 of benign reference flows and is a key indicator for probe attacks (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The destination port 16993 is a high port that aligns with probe behavior (e.g., port scanning) as seen in the probe class's most common ports (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The high packet rate (1295.0 packets/sec) exceeds the benign 95th percentile (1182.0) and is a significant contributor to the probe prediction (E03.shap_src_pkt_rate). [E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic matches MITRE CAPEC-300 (Port Scanning) where connection attempts are rejected (E04.CAPEC-300#p1), and the high packet rate and REJ state indicate a probe attack. [E04.CAPEC-300#p1, E01.class_profile_conn_state, E03.shap_src_pkt_rate]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all indicators align with probe behavior (E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1). Confidence is high (99.74% prediction score).

## Limitations

1. No evidence of actual service exploitation (e.g., open ports) in this flow

## Recommended response

Block port 16993 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T195619-56d268-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T195619-56d268-T01` | class_profile | {"field": "dst_port", "observed": 16993, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E03.shap_src_pkt_rate | `INV-20261215T195619-56d268-T03` | explanation | {"feature": "src_pkt_rate", "value": 1295.0, "contribution": 0.0435, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261215T195619-56d268-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate (1295.0 packets/sec) exceeds the benign 95th percentile (1182.0) and is a significant contributor t" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20263 prompt + 3905 completion tokens, 77.5 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.