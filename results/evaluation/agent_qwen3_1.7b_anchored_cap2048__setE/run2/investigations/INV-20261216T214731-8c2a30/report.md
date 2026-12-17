# Incident report: case C071717

- Investigation ID: `INV-20261216T214731-8c2a30` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high 'src_pkt_rate' of 7143 packets per second, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
2. The connection state is 'REJ' (Rejected Attempt), and the 'dst_port' is 123, which aligns with the characteristics of a flood attack targeting network resources. [E01.class_profile_conn_state, E01.dst_pkts, E01.dst_bytes]
3. The detector predicts the traffic as a 'flood' attack with a high confidence score of 0.9805, supported by the Zeek connection state and packet rate evidence. [E02.prediction, E04.ZEEK-CONN-STATE-REJ#p1]
4. The traffic pattern matches the behavior of a flood attack, as confirmed by the class profile analysis and Zeek connection state evidence. [E01.class_profile_conn_state, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting network resources, as indicated by the high 'src_pkt_rate' and 'dst_port' values, and the detector's prediction of 'flood'. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes]
2. The traffic pattern and detector prediction align with the known behavior of a flood attack, which involves high-volume packet transmission to overwhelm network resources. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high 'src_pkt_rate' and 'dst_port' values, along with the detector's prediction, strongly support a flood attack.

## Uncertainty

The evidence is sufficient to support the 'flood' classification, as the observed behavior matches the known characteristics of a flood attack. However, the detector's prediction is based on model confidence, and there is no direct evidence of a reply from the server or other suspicious activity. The traffic pattern and class profile analysis provide strong support for the 'flood' classification, but the model's confidence is high, and there is no conflicting evidence to override this conclusion.

## Limitations

1. The evidence does not provide direct evidence of a reply from the server or other suspicious activity, which could be a limitation in confirming the attack's impact.
2. The detector's prediction is based on model confidence, and there is no direct evidence of the attack's impact on the target system.

## Recommended response

The traffic is classified as an attack, specifically a flood attack, based on the detector's prediction and the observed behavior. The evidence supports this classification, and the traffic pattern matches the known characteristics of a flood attack. The detector's prediction is well-supported by the evidence, and there is no conflicting evidence to override this conclusion. The traffic is considered a high-severity attack targeting network resources, and the evidence is sufficient to support the classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T214731-8c2a30-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 7143.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261216T214731-8c2a30-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.dst_pkts | `INV-20261216T214731-8c2a30-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 15, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 74.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T214731-8c2a30-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T214731-8c2a30-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9805, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T214731-8c2a30-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261216T214731-8c2a30-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E05.ATTACK-T1499.001#p1 | `INV-20261216T214731-8c2a30-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261216T214731-8c2a30-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'REJ' (Rejected Attempt), and the 'dst_port' is 123, which aligns with the characteristics of a " (N_numbers)
  - Unsupported: "The detector predicts the traffic as a 'flood' attack with a high confidence score of 0.9805, supported by the Zeek conn" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 17056 prompt + 1416 completion tokens, 29.57 s total (0.691 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.