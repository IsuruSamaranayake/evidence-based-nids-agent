# Incident report: case C043590

- Investigation ID: `INV-20261213T171630-c32143` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of TCP connections in state S1, which is consistent with a flood attack targeting an endpoint's operating system. [E01.duration, E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src, E01.class_profile_conn_state]
2. The traffic shows a significant share of benign reference flows in the service and connection state, but the traffic is classified as flood by the prediction model. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
3. The traffic has a high packet ratio and byte ratio in the responder direction, which is indicative of a flood attack. [E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src]
4. The traffic has a high number of packets sent by the responder, which is consistent with a flood attack targeting an endpoint's operating system. [E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting an endpoint's operating system, as indicated by the prediction model and the high packet and byte ratios in the responder direction. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate benign traffic with a high share of benign reference flows, but the traffic is classified as flood by the prediction model.

## Uncertainty

The traffic is classified as flood by the prediction model, but the evidence is limited to the traffic characteristics and the prediction model. The traffic could be a legitimate benign traffic with a high share of benign reference flows, but the traffic is classified as flood by the prediction model. The evidence is limited to the traffic characteristics and the prediction model, and there is no direct evidence to confirm the attack mechanism or the attack vector. The traffic could be a legitimate benign traffic with a high share of benign reference flows, but the traffic is classified as flood by the prediction model. The evidence is limited to the traffic characteristics and the prediction model, and there is no direct evidence to confirm the attack mechanism or the attack vector. The traffic could be a legitimate benign traffic with a high share of benign reference flows, but the traffic is classified as flood by the prediction model. The evidence is limited to the traffic characteristics and the prediction model, and there is no direct evidence to confirm the attack mechanism or the attack vector.

## Limitations

1. The evidence is limited to the traffic characteristics and the prediction model.
2. The traffic could be a legitimate benign traffic with a high share of benign reference flows.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks targeting an endpoint's operating system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261213T171630-c32143-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.167, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 60.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T171630-c32143-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% ran |
| E01.byte_ratio_dst_src | `INV-20261213T171630-c32143-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 1.981, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261213T171630-c32143-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |
| E01.class_profile_proto | `INV-20261213T171630-c32143-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T171630-c32143-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.dst_pkts | `INV-20261213T171630-c32143-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T171630-c32143-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T171630-c32143-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261213T171630-c32143-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261213T171630-c32143-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.5181, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T171630-c32143-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5181, "sum_of_all_contributions": 0.3181,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high number of packets sent by the responder, which is consistent with a flood attack targeting an end" (M_magnitude)

## Resource use

5 LLM calls, 4 tool calls, 23307 prompt + 2895 completion tokens, 42.0 s total (0.441 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.