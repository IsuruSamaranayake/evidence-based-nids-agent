# Incident report: case C064512

- Investigation ID: `INV-20261213T195021-104303` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (connection attempt rejected) occurs in 0.0004% of benign flows and 83.45% of probe flows (E01.class_profile_conn_state, E01.conn_state="REJ") [E01.class_profile_conn_state, E01.class_profile_conn_state]
2. The flow duration (0.000132s) is below the 5th percentile of benign flows (0.000422s) and aligns with probe scan patterns (E01.duration) [E01.duration]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (port scanning) where REJ states indicate rejected connections during service discovery (E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1) [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state, E01.duration]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence exists; the REJ state and short duration are consistent with probe attacks per MITRE CAPEC-300 and Zeek documentation. Confidence is high (99.71% model score).

## Limitations

1. No evidence of actual service exploitation (e.g., open ports) in this flow

## Recommended response

Monitor for further probe activity on port 12572 and block port scans targeting this IP range

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T195021-104303-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261213T195021-104303-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.duration | `INV-20261213T195021-104303-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261213T195021-104303-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T195021-104303-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19055 prompt + 3688 completion tokens, 93.19 s total (0.55 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.