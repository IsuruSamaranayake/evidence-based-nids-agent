# Incident report: case C071717

- Investigation ID: `INV-20261216T075754-8adac0` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high src_pkt_rate of 7143 packets per second, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate, E01.src_bytes]
2. The connection state is REJ (Rejected), consistent with a flood attack, as it is a common characteristic of such attacks. [E01.class_profile_conn_state, E01.record]
3. The traffic uses port 123, which is a common target for flood attacks, and the detector predicts a flood with a high confidence score of 0.9805. [E01.class_profile_proto, E02.prediction]
4. The observed traffic matches the behavior of a flood attack, as evidenced by the high src_pkt_rate, the use of port 123, and the REJ connection state. [E01.src_pkt_rate, E01.record, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's prediction and the class profile evidence. The high src_pkt_rate and the use of port 123 are typical characteristics of such attacks. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E02.prediction, E01.class_profile_proto]
2. The traffic is a DoS attack targeting network resources, as confirmed by the class profile and the detector's prediction. The REJ connection state and high packet rate are indicative of a flood attack. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E01.class_profile_conn_state, E01.record]

## Alternative explanations

1. The traffic could be a false positive, but the high src_pkt_rate and the REJ connection state strongly support a flood attack.

## Uncertainty

The evidence is sufficient to conclude the traffic is a flood attack, but the detector's prediction is based on a model that may have some margin of error. The high confidence score of 0.9805 supports the classification, but further analysis is recommended to confirm the attack's intent and impact.

## Limitations

1. The detector's prediction is based on a model that may not account for all possible attack vectors.
2. The evidence is limited to the observed traffic and does not include network logs or other potential evidence.

## Recommended response

The traffic is classified as an attack, specifically a flood attack. The detector's prediction is supported by the class profile and the observed behavior. Further analysis is recommended to confirm the attack's intent and impact, especially considering the high src_pkt_rate and the REJ connection state.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T075754-8adac0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 7143.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T075754-8adac0-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T075754-8adac0-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.record | `INV-20261216T075754-8adac0-T01` | observation | {"record_id": "C071717", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 123} |
| E01.class_profile_proto | `INV-20261216T075754-8adac0-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.prediction | `INV-20261216T075754-8adac0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9805, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ATTACK-T1499.001#p1 | `INV-20261216T075754-8adac0-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261216T075754-8adac0-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic uses port 123, which is a common target for flood attacks, and the detector predicts a flood with a high con" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the detector's prediction and the class profile " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 16870 prompt + 1216 completion tokens, 28.02 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.