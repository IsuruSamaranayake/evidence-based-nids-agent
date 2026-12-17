# Incident report: case C020294

- Investigation ID: `INV-20261215T195248-f5cb6e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 83.45% of probe training flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The flow exhibits a high packet rate (1321 pps) above the benign 95th percentile (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection duration (0.000514s) is below the benign 5th percentile (E01.duration). [E01.duration]

## Security interpretation

1. The flow matches port scanning behavior (CAPEC-300) where connection attempts are rejected to identify open ports (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.class_profile_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all features align with probe behavior (CAPEC-300/T1046). Confidence: high (99.74% model score).

## Limitations

1. No evidence of actual service discovery or exploitation

## Recommended response

Block port 4737 (E01.class_profile_dst_port) to prevent further scanning.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T195248-f5cb6e-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261215T195248-f5cb6e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1321.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T195248-f5cb6e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000514, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261215T195248-f5cb6e-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20397 prompt + 3428 completion tokens, 69.41 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.