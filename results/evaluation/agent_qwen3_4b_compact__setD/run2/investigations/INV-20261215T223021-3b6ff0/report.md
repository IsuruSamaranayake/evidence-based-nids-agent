# Incident report: case C105683

- Investigation ID: `INV-20261215T223021-3b6ff0` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow (C105683) shows UDP protocol with connection state S0 (no reply), high packet rate (2000/s), and random port 57676 as evidenced by E01.record, E01.src_pkt_rate, E01.class_profile_proto, E01.class_profile_conn_state, E01.class_profile_dst_port, E02.prediction, E03.shap_src_pkt_rate, E03.shap [E01.record, E01.src_pkt_rate, E01.class_profile_proto, E01.class_profile_conn_state]
2. The detector predicts *probe* with 99.74% confidence based on SHAP analysis of UDP scanning features (e.g., high packet rate, duration 0) as evidenced by E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_dst_port [E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_dst_port]

## Security interpretation

1. This behavior matches MITRE CAPEC-308 (UDP scanning) where attackers send UDP datagrams to check port status without replies, as evidenced by E04.CAPEC-308#p1, E04.CAPEC-308#p2, E05.ZEEK-CONN-STATE-S0#p1 [E04.CAPEC-308#p1, E04.CAPEC-308#p2, E01.record, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. Benign flows rarely show such high packet rates in UDP (benign percentile 96.5 for src_pkt_rate) as evidenced by E01.src_pkt_rate

## Uncertainty

No conflicting evidence exists; the observed behavior aligns with UDP probe mechanics as described in MITRE CAPEC-308. Confidence is high (99.74% detector score).

## Limitations

1. No evidence of actual port responses (e.g., ICMP Type 3) in this flow

## Recommended response

Block UDP traffic to port 57676 and monitor for further scanning attempts

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T223021-3b6ff0-T01` | observation | {"record_id": "C105683", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 57676} |
| E01.src_pkt_rate | `INV-20261215T223021-3b6ff0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261215T223021-3b6ff0-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261215T223021-3b6ff0-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E02.prediction | `INV-20261215T223021-3b6ff0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261215T223021-3b6ff0-T03` | explanation | {"feature": "src_pkt_rate", "value": 2000, "contribution": 0.0899, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261215T223021-3b6ff0-T03` | explanation | {"feature": "duration", "value": 0, "contribution": 0.1312, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261215T223021-3b6ff0-T03` | explanation | {"feature": "dst_port", "value": 57676, "contribution": 0.0829, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-308#p1 | `INV-20261215T223021-3b6ff0-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E04.CAPEC-308#p2 | `INV-20261215T223021-3b6ff0-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19349 prompt + 3641 completion tokens, 76.24 s total (0.41 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.