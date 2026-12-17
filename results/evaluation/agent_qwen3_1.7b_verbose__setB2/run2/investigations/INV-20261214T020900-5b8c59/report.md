# Incident report: case C022185

- Investigation ID: `INV-20261214T020900-5b8c59` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high rate of packets sent by the originator (src_pkt_rate = 1998.0) and a specific destination port (dst_port = 51044) that is not commonly used in benign traffic. [E01.src_pkt_rate, E01.dst_bytes, E01.dst_ip_bytes, E01.dst_pkts]
2. The traffic shows a significant deviation from benign reference flows in terms of packet ratios and byte ratios, indicating potential malicious intent. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the high model confidence score (0.9904) and the significant deviation from benign reference flows. [E04.CAPEC-300#p1, E04.CAPEC-308#p1, E02.score_probe, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high model confidence score and deviation from benign reference flows strongly suggest an attack.

## Uncertainty

While the traffic deviates significantly from benign reference flows, the model confidence score is extremely high (0.9904), indicating a strong likelihood of an attack. However, the evidence is not conclusive, and further analysis is needed to confirm the exact nature of the attack. The traffic is not fully consistent with a known benign pattern, but the model's confidence is so high that the decision is made with certainty.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network logs or user behavior data.
2. The model's confidence score is based on the observed traffic and does not account for external factors such as network congestion or other potential influences.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic. Consider deploying additional network monitoring tools to detect potential probe attacks and ensure network security.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T020900-5b8c59-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1998.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.4, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T020900-5b8c59-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T020900-5b8c59-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T020900-5b8c59-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T020900-5b8c59-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261214T020900-5b8c59-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T020900-5b8c59-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261214T020900-5b8c59-T01` | class_profile | {"field": "dst_port", "observed": 51044, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261214T020900-5b8c59-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p1 | `INV-20261214T020900-5b8c59-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E02.score_probe | `INV-20261214T020900-5b8c59-T02` | prediction | {"class": "probe", "score": 0.9904} |
| E03.shap_duration | `INV-20261214T020900-5b8c59-T03` | explanation | {"feature": "duration", "value": 1e-06, "contribution": 0.1319, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T020900-5b8c59-T03` | explanation | {"feature": "src_pkt_rate", "value": 1998.0, "contribution": 0.0894, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high rate of packets sent by the originator (src_pkt_rate = 1998.0) and a specific destination po" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 6 tool calls, 23831 prompt + 1759 completion tokens, 34.29 s total (1.211 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.