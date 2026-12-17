# Incident report: case C064512

- Investigation ID: `INV-20261214T085416-607deb` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 0.04% of benign flows but 83.45% of probe flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The flow duration (0.000132s) is below the 5th percentile of benign flows (E01.duration). [E01.duration]

## Security interpretation

1. The REJ state indicates a port scan attempt, as probe attacks use REJ to reject connection attempts (E02.CAPEC-300#p1, E03.ZEEK-CONN-STATE-REJ#p1). [E02.CAPEC-300#p1, E03.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The port 12572 is uncommon but typical for random port scans in probe attacks (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence; REJ state is highly specific to probe attacks (83.45% share), and the short duration aligns with probe behavior. Confidence: high.

## Limitations

1. Port 12572 is not in standard ports for any class, but probe attacks scan random ports.

## Recommended response

Block port 12572 and monitor for additional scan attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T085416-607deb-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.duration | `INV-20261214T085416-607deb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E02.CAPEC-300#p1 | `INV-20261214T085416-607deb-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T085416-607deb-T03` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 17081 prompt + 3748 completion tokens, 62.77 s total (0.008 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.