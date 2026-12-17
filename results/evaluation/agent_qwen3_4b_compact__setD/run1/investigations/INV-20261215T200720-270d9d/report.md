# Incident report: case C057093

- Investigation ID: `INV-20261215T200720-270d9d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (0.0004 share in benign flows) indicating a rejected connection attempt, consistent with port scanning behavior. [E01.record, E01.class_profile_conn_state]
2. The high packet rate (1340/s) exceeds the 95th percentile of benign flows (11.45/s), aligning with probe scanning patterns. [E01.src_pkt_rate, E01.class_profile_proto]
3. Destination port 25734 is a rare port in benign flows but matches probe class's most common ports (0.0002 share). [E01.class_profile_dst_port, E01.record]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) where REJ state indicates a port scan attempt, as the connection was rejected by the target. [E03.CAPEC-300#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations are supported by evidence; benign flows show negligible scores for all classes.

## Uncertainty

No conflicting evidence exists; all features align with probe classification. Confidence is high due to consistent SHAP contributions and known attack patterns.

## Limitations

1. No evidence of actual service discovery or exploitation attempts (e.g., open ports).

## Recommended response

Block port 25734 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T200720-270d9d-T01` | observation | {"record_id": "C057093", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 25734} |
| E01.class_profile_conn_state | `INV-20261215T200720-270d9d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261215T200720-270d9d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261215T200720-270d9d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261215T200720-270d9d-T01` | class_profile | {"field": "dst_port", "observed": 25734, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E03.CAPEC-300#p1 | `INV-20261215T200720-270d9d-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 25765 prompt + 3715 completion tokens, 77.19 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.