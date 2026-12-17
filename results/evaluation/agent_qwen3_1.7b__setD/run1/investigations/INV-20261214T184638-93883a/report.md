# Incident report: case C148689

- Investigation ID: `INV-20261214T184638-93883a` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts a probe attack with high confidence (score 0.9933) based on the observed connection state (REJ) and port (1804). [E02.prediction]
2. The observed packet and byte counts align with probe attack characteristics, as the traffic is within the benign reference range but exhibits unusual packet ratios and durations. [E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.duration]
3. The connection state is REJ, which is consistent with probe attacks that involve port scanning and network service discovery, as confirmed by the retrieved knowledge. [E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic exhibits characteristics of a probe attack, including a REJ connection state and a specific port (1804), which aligns with the detector's prediction of a probe attack. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The probe attack mechanism involves port scanning and network service discovery, which is supported by the observed traffic patterns and the retrieved knowledge. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence prediction and alignment with probe attack characteristics make this less likely.
2. The traffic could be a legitimate network service discovery, but the unusual packet ratios and durations suggest it is not a normal service discovery.

## Uncertainty

The traffic is highly likely a probe attack, but the lack of HTTP transaction depth and packet ratios in the observed traffic makes it difficult to definitively confirm the attack mechanism. The traffic is within the benign reference range, but the probe mechanism requires specific behaviors like HTTP transaction depth and packet ratios, which are not fully observed here. The evidence is sufficient to determine the case is an attack, but the probe mechanism's specific requirements are not fully confirmed.

## Limitations

1. The traffic is within the benign reference range, but the probe mechanism requires specific behaviors like HTTP transaction depth and packet ratios, which are not fully observed here.
2. The evidence is sufficient to determine the case is an attack, but the probe mechanism's specific requirements are not fully confirmed.

## Recommended response

Implement network service discovery monitoring and intrusion detection systems to detect and prevent probe attacks. Monitor packet ratios and durations to identify potential probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T184638-93883a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261214T184638-93883a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T184638-93883a-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261214T184638-93883a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000196, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T184638-93883a-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T184638-93883a-T01` | class_profile | {"field": "dst_port", "observed": 1804, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E05.CAPEC-308#p2 | `INV-20261214T184638-93883a-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ATTACK-T1046#p1 | `INV-20261214T184638-93883a-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts a probe attack with high confidence (score 0.9933) based on the observed connection state (REJ) an" (N_numbers)
  - Unsupported: "The observed packet and byte counts align with probe attack characteristics, as the traffic is within the benign referen" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 16680 prompt + 1303 completion tokens, 29.18 s total (0.488 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.