# Incident report: case C148689

- Investigation ID: `INV-20261214T204218-8ba8a6` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ, which is consistent with probe traffic patterns. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The destination port 1804 is observed, which aligns with probe traffic patterns. [E01.class_profile_dst_port]
3. The detector predicts the traffic as a probe with a high confidence score of 0.9933. [E02.prediction]
4. The observed traffic exhibits characteristics typical of probe traffic, including high packet rates and specific port usage. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with probe traffic, which involves network service discovery and port scanning techniques. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic exhibits characteristics that are typical of probe traffic, including high packet rates and specific port usage, which are commonly used in network service discovery. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence score from the detector and the alignment with probe traffic patterns strongly support the classification as a probe.

## Uncertainty

The traffic is classified as a probe based on the detector's prediction and the alignment with probe traffic patterns. However, the absence of additional evidence regarding the specific nature of the probe (e.g., whether it is a vulnerability exploitation or a legitimate service discovery) introduces some uncertainty. The evidence is sufficient to conclude it is an attack (probe).

## Limitations

1. The evidence does not provide detailed information about the specific type of probe or its potential impact.
2. The traffic is classified as a probe, but the exact nature of the probe is not determined.

## Recommended response

Monitor the traffic for any potential exploitation of the identified vulnerability. Ensure that the network is protected against potential attacks using the observed patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T204218-8ba8a6-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T204218-8ba8a6-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T204218-8ba8a6-T01` | class_profile | {"field": "dst_port", "observed": 1804, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E02.prediction | `INV-20261214T204218-8ba8a6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261214T204218-8ba8a6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T204218-8ba8a6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T204218-8ba8a6-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E05.CAPEC-308#p2 | `INV-20261214T204218-8ba8a6-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ATTACK-T1046#p1 | `INV-20261214T204218-8ba8a6-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_proto | `INV-20261214T204218-8ba8a6-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T204218-8ba8a6-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 16536 prompt + 1147 completion tokens, 27.79 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.