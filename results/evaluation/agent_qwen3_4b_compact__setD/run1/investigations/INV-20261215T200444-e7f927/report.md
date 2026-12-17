# Incident report: case C135286

- Investigation ID: `INV-20261215T200444-e7f927` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, which is observed in 83.45% of probe flows (E01.class_profile_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The high packet rate (1738.0 packets per second, E01.src_pkt_rate) exceeds the 95th percentile of benign flows (E01.src_pkt_rate) and aligns with probe attack patterns. [E01.src_pkt_rate]

## Security interpretation

1. This flow exhibits characteristics of port scanning (CAPEC-300), where adversaries scan ports to identify open services (E04.CAPEC-300#p1), consistent with the REJ state and high packet rate. [E04.CAPEC-300#p1, E01.class_profile_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. No alternative explanations were found; all evidence points to probe attack behavior.

## Uncertainty

No conflicting evidence exists; all metrics align with probe attack mechanisms (E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1). Confidence is high (99.74% prediction score).

## Limitations

1. The flow duration (0.000151s) is extremely short, but this is consistent with probe attacks (E01.duration).

## Recommended response

Block port scanning attempts and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T200444-e7f927-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261215T200444-e7f927-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261215T200444-e7f927-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261215T200444-e7f927-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, which is observed in 83.4" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 20361 prompt + 3381 completion tokens, 69.21 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.