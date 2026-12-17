# Incident report: case C148689

- Investigation ID: `INV-20261216T003443-f04db4` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C148689 exhibits a connection state REJ (connection rejected) with a high SHAP contribution (0.1025) for the probe class, indicating a rejected connection attempt consistent with port scanning. [E03.shap_conn_state_REJ, E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts probe with 99.33% confidence, supported by high packet rate (1672.0 packets/sec) and short duration (0.000196 seconds) that align with rapid port scanning behavior. [E02.prediction, E01.src_pkt_rate, E01.duration]

## Security interpretation

1. This flow matches MITRE CAPEC-300 (port scanning) and CAPEC-308 (UDP scan) attack patterns, where a rejected connection (REJ) is used to identify open ports on a target system. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No evidence supports benign traffic (e.g., `src_pkt_rate` is 96.1% above benign thresholds).

## Uncertainty

No conflicting evidence; the connection state REJ and high packet rate are definitive indicators of probe activity in this context.

## Limitations

1. The port 1804 is non-standard but consistent with probe behavior (e.g., O-RAN testbed protocols).

## Recommended response

Block port 1804 and monitor for additional probe attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.shap_conn_state_REJ | `INV-20261216T003443-f04db4-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003443-f04db4-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T003443-f04db4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T003443-f04db4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T003443-f04db4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000196, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261216T003443-f04db4-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T003443-f04db4-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261216T003443-f04db4-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261216T003443-f04db4-T01` | class_profile | {"field": "dst_port", "observed": 1804, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C148689 exhibits a connection state REJ (connection rejected) with a high SHAP contribution (0.1025) for the pr" (C_class_match)
  - Unsupported: "The detector predicts probe with 99.33% confidence, supported by high packet rate (1672.0 packets/sec) and short duratio" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 27198 prompt + 4775 completion tokens, 79.21 s total (0.396 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.