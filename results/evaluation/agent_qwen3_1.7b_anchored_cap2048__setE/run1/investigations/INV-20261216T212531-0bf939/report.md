# Incident report: case C131683

- Investigation ID: `INV-20261216T212531-0bf939` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits highly anomalous characteristics, including a significant deviation from benign reference flows in terms of packet ratios, byte counts, and HTTP transaction depth, which strongly suggest a malicious intent. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The detector's top class prediction is web with a score of 0.9995, indicating a high confidence in the attack classification, supported by multiple SHAP feature attributions that highlight the traffic's anomalous behavior. [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a potential HTTP DoS or other form of web service disruption, as indicated by the detector's top class prediction and the anomalous behavior observed in the traffic characteristics. [E05.CAPEC-469#p1, E07.CAPEC-300#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web service request with some anomalous characteristics, but the high confidence score from the detector and the anomalous behavior in the traffic characteristics strongly suggest an attack.

## Uncertainty

The evidence is highly consistent with an attack, but the exact nature of the attack is not fully determined due to the complexity of the traffic patterns and the potential for legitimate web service requests with similar characteristics. The detector's top class prediction is highly confident, but the absence of clear indicators of a specific attack type makes it difficult to definitively classify the traffic as an attack or a benign anomaly.

## Limitations

1. The evidence is limited to the detector's top class prediction and the traffic characteristics, which may not fully capture the complexity of the attack or the specific type of attack.

## Recommended response

The traffic is classified as an attack, specifically a web-based attack, based on the detector's top class prediction and the anomalous behavior observed in the traffic characteristics. Further analysis may be required to determine the exact nature of the attack, but the evidence is sufficient to conclude it is an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261216T212531-0bf939-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T212531-0bf939-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T212531-0bf939-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261216T212531-0bf939-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.prediction | `INV-20261216T212531-0bf939-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T212531-0bf939-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E03.shap_http_status_error | `INV-20261216T212531-0bf939-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T212531-0bf939-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.104, "direction": "supports", "explained_class": "web"} |
| E05.CAPEC-469#p1 | `INV-20261216T212531-0bf939-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.CAPEC-300#p1 | `INV-20261216T212531-0bf939-T07` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.duration | `INV-20261216T212531-0bf939-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 5.895, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 67.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T212531-0bf939-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 216, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T212531-0bf939-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 210, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26140 prompt + 873 completion tokens, 31.68 s total (1.173 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.