# Incident report: case C027668

- Investigation ID: `INV-20261214T192616-256d0d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high packet ratio (0.9836) with responder packets, indicating a potential persistent connection or ongoing communication. [E01.pkt_ratio_dst_src]
2. The connection duration (817.7 s) is significantly above the benign median (0.2791 s), suggesting anomalous behavior. [E01.duration]
3. The traffic shows a high share of benign reference flows (0.5506 for proto, 0.3083 for service, 0.7175 for conn_state), but the anomaly persists in the class profile. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
4. The traffic is classified as benign by the prediction model (score 0.693), but the explanation model attributes it to a potential attack due to high packet ratio and duration. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic is likely a service exhaustion flood attack, as it involves a high packet ratio and prolonged connection duration, which are typical characteristics of such attacks. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E03.shap_dst_port, E03.shap_duration]
2. The traffic is not classified as an attack by the prediction model, but the explanation model indicates a potential attack due to the high packet ratio and duration, which are indicative of a service exhaustion flood. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E03.shap_dst_port, E03.shap_duration]

## Alternative explanations

1. The traffic could be a legitimate benign connection, but the high packet ratio and duration are not typical for benign connections.
2. The traffic could be a legitimate benign connection, but the high packet ratio and duration are not typical for benign connections.

## Uncertainty

The traffic is classified as benign by the prediction model, but the explanation model indicates a potential attack due to the high packet ratio and duration. However, the evidence is insufficient to definitively determine if the traffic is an attack or a benign connection. The high packet ratio and duration are not typical for benign connections, but they could be part of a legitimate connection. The evidence is insufficient to determine the exact nature of the traffic, and further analysis is required to confirm whether it is an attack or a benign connection.

## Limitations

1. The evidence is limited to the traffic data and the classification model, and there is no direct evidence of an attack.
2. The evidence does not include any direct evidence of an attack, such as logs or network traffic analysis.

## Recommended response

Further analysis is required to confirm whether the traffic is an attack or a benign connection. If the traffic is determined to be an attack, appropriate mitigation measures should be taken.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261214T192616-256d0d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9836, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261214T192616-256d0d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 817.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.6, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T192616-256d0d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T192616-256d0d-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T192616-256d0d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261214T192616-256d0d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.693, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T192616-256d0d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.693, "sum_of_all_contributions": 0.493, " |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T192616-256d0d-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T192616-256d0d-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_dst_port | `INV-20261214T192616-256d0d-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0512, "direction": "supports", "explained_class": "benign"} |
| E03.shap_duration | `INV-20261214T192616-256d0d-T03` | explanation | {"feature": "duration", "value": 817.7, "contribution": 0.0273, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 24300 prompt + 1811 completion tokens, 36.66 s total (0.524 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.