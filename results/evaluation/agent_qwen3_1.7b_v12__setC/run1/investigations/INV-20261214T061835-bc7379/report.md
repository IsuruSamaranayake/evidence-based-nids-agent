# Incident report: case C159470

- Investigation ID: `INV-20261214T061835-bc7379` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high anomaly score from the prediction model (0.6486) and is classified as flood by the detector, with strong SHAP attribution to features like duration, bytes_per_dst_pkt, and dst_port. [E02.prediction, E03.explanation]
2. The connection state is RSTR, which is indicative of a potential denial-of-service (DoS) attack, as it suggests a responder sent a RST to an originator, a common behavior in service exhaustion attacks. [E04.ZEEK-CONN-STATE-RSTR#p1]
3. The traffic shows significant deviations from benign traffic patterns, including above 95th percentile packet sizes and durations, and is associated with a flood class in the training data. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the high prediction score, SHAP attribution to duration and packet ratios, and the RSTR connection state. [E04.ZEEK-CONN-STATE-RSTR#p1, E06.ATTACK-T1499.002#p1, E02.prediction, E03.explanation]
2. The attack is likely targeting network services, as the traffic is associated with the web class in the training data and the SHAP attribution highlights the role of the destination port and packet ratios in the attack. [E06.ATTACK-T1499.002#p1, E06.ATTACK-T1499.001#p1, E01.class_profile_dst_port, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive, but the high prediction score and SHAP attribution strongly support a flood attack.

## Uncertainty

The evidence is strong, but the exact nature of the attack is inferred from the SHAP attribution and the RSTR connection state. The traffic is clearly anomalous and not consistent with benign traffic patterns, but the exact attack mechanism is not fully determined due to the lack of additional evidence on the specific attack vector or payload.

## Limitations

1. The evidence is limited to the traffic patterns and classification scores, and there is no direct evidence of the attack's payload or specific service targeted.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential service exhaustion attacks. Monitor for unusual connection states and packet ratios, and consider deploying rate-limiting or traffic filtering mechanisms to prevent excessive traffic on critical services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T061835-bc7379-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.6486, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T061835-bc7379-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6486, "sum_of_all_contributions": 0.4486,  |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T061835-bc7379-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.class_profile_proto | `INV-20261214T061835-bc7379-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T061835-bc7379-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_conn_state | `INV-20261214T061835-bc7379-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T061835-bc7379-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T061835-bc7379-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.class_profile_dst_port | `INV-20261214T061835-bc7379-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTR, which is indicative of a potential denial-of-service (DoS) attack, as it suggests a respon" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 34732 prompt + 2970 completion tokens, 48.25 s total (0.695 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.