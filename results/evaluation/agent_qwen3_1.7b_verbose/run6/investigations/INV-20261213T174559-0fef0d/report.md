# Incident report: case C064512

- Investigation ID: `INV-20261213T174559-0fef0d` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a REJ connection state, which is consistent with probe activities such as network service discovery and port scanning. This aligns with the detector's prediction of a probe class. [E01.class_profile_conn_state]
2. The traffic shows a short duration and low packet count, which are typical characteristics of probe activities, as evidenced by the model's prediction and the detector's classification. [E01.duration, E01.src_pkts, E01.dst_pkts]
3. The traffic does not show signs of malicious activity such as brute force, flood, or web attacks, which are common in other attack classes. This further supports the classification of the traffic as a probe. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a probe activity, as evidenced by the detector's prediction and the model's attribution. The probe class is well-supported by the retrieved knowledge, including network service discovery and port scanning. [E05.CAPEC-308#p2, E05.CAPEC-300#p1, E02.prediction, E03.explanation]
2. The traffic does not exhibit characteristics of malicious attacks such as brute force, flood, or web attacks, which are common in other attack classes. This further supports the classification of the traffic as a probe. [E05.CAPEC-300#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a probe classification.

## Uncertainty

The evidence is sufficient to support the classification of the traffic as a probe, but the traffic's characteristics are not fully distinct from other probe activities. The model's prediction and the detector's classification provide strong support, but the traffic's behavior is not entirely unique to probes, making the classification slightly ambiguous.

## Limitations

1. The traffic's characteristics are not fully distinct from other probe activities, which may affect the classification's certainty.

## Recommended response

Monitor the traffic for any potential changes in behavior and ensure that the probe activity is properly documented and analyzed for any potential misclassification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T174559-0fef0d-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.duration | `INV-20261213T174559-0fef0d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261213T174559-0fef0d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T174559-0fef0d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261213T174559-0fef0d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T174559-0fef0d-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E05.CAPEC-308#p2 | `INV-20261213T174559-0fef0d-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.CAPEC-300#p1 | `INV-20261213T174559-0fef0d-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.prediction | `INV-20261213T174559-0fef0d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T174559-0fef0d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 22744 prompt + 1138 completion tokens, 28.81 s total (0.41 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.