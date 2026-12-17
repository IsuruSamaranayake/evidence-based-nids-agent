# Incident report: case C049393

- Investigation ID: `INV-20261216T003320-35bde1` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts `probe` with 99.73% confidence (E02.score_probe). [E02.score_probe]
2. The connection state is `REJ` (rejected), which occurs in only 0.0004% of benign flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
3. The source packet rate (1711.0 packets/sec) is 96.2% above the benign 95th percentile (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and CAPEC-308 (UDP scan) where probes check port states via rejected connections (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. No evidence supports benign activity (e.g., port 2288 is non-standard for benign traffic).

## Uncertainty

No conflicting evidence; the REJ state and high packet rate are consistent with probe attacks (99.73% confidence).

## Limitations

1. Port 2288 is uncommon in benign flows (E01.class_profile_dst_port).

## Recommended response

Block port 2288 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261216T003320-35bde1-T02` | prediction | {"class": "probe", "score": 0.9973} |
| E01.class_profile_conn_state | `INV-20261216T003320-35bde1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261216T003320-35bde1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1711.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261216T003320-35bde1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T003320-35bde1-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 27573 prompt + 5110 completion tokens, 82.82 s total (0.392 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.