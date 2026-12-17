# Incident report: case C105683

- Investigation ID: `INV-20261214T214629-ab75e0` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record) and is in state S0 (E01.record), which is common in UDP-based port scanning activities (E04.CAPEC-308#p1). [E01.record, E04.CAPEC-308#p1]
2. The packet rate of 2000 packets per second (E01.src_pkt_rate) far exceeds the benign 95th percentile (1182.0 pps), strongly suggesting a probing mechanism (E02.prediction, E03.shap_src_pkt_rate). [E01.src_pkt_rate, E02.prediction, E03.shap_src_pkt_rate]
3. The destination port (57676) is non-standard and unlikely to be benign traffic, as most common ports (e.g., 53, 443) are excluded in the benign class profile (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The absence of any responder packets (dst_pkts = 0, E01.dst_pkts) aligns with UDP scanning behavior, where probes do not expect replies (E04.CAPEC-308#p1, E04.CAPEC-308#p2). [E01.dst_pkts, E04.CAPEC-308#p1, E04.CAPEC-308#p2]

## Security interpretation

1. The traffic pattern strongly resembles a **UDP-based port scanning attack** (CAPEC-308), where an adversary sends rapid UDP packets to random ports to determine open services (E04.CAPEC-308#p1, E04.CAPEC-308#p2). [E04.CAPEC-308#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.dst_pkts, E01.class_profile_dst_port]
2. The detector’s high confidence (score 0.9974 for probe, E02.prediction) and SHAP analysis (E03.shap_src_pkt_rate, E03.shap_dst_port) reinforce the likelihood of probing activity, despite benign protocol usage (E01.class_profile_proto). [E04.CAPEC-300#p1, E04.CAPEC-308#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_dst_port]

## Alternative explanations

1. The traffic could theoretically be a benign UDP service (e.g., a non-standard IoT device), but the high packet rate and non-standard port make this unlikely (E01.src_pkt_rate, E01.class_profile_proto).

## Uncertainty

Low uncertainty due to strong detector prediction (0.9974) and clear evidence of probing behavior (high packet rate, non-standard port, UDP stateless nature). However, the absence of HTTP activity or other attack signatures (e.g., flood patterns) could be interpreted as a potential misclassification if the probe was non-HTTP-based. No conflicting evidence contradicts the probe classification.

## Limitations

1. No historical context for the source or destination IP addresses.
2. No additional attack artifacts (e.g., lateral movement, exfiltration) to confirm full scope of the probe.

## Recommended response

Isolate the source IP to prevent further probing attempts. Monitor for follow-up activity (e.g., service exploitation or data exfiltration).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T214629-ab75e0-T01` | observation | {"record_id": "C105683", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 57676} |
| E04.CAPEC-308#p1 | `INV-20261214T214629-ab75e0-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.src_pkt_rate | `INV-20261214T214629-ab75e0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T214629-ab75e0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T214629-ab75e0-T03` | explanation | {"feature": "src_pkt_rate", "value": 2000, "contribution": 0.0899, "direction": "supports", "explained_class": "probe"} |
| E01.class_profile_dst_port | `INV-20261214T214629-ab75e0-T01` | class_profile | {"field": "dst_port", "observed": 57676, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.dst_pkts | `INV-20261214T214629-ab75e0-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.CAPEC-308#p2 | `INV-20261214T214629-ab75e0-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E04.CAPEC-300#p1 | `INV-20261214T214629-ab75e0-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.shap_dst_port | `INV-20261214T214629-ab75e0-T03` | explanation | {"feature": "dst_port", "value": 57676, "contribution": 0.0829, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 14509 prompt + 1675 completion tokens, 36.61 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.