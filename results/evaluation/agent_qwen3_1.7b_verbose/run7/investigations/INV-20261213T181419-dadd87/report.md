# Incident report: case C064512

- Investigation ID: `INV-20261213T181419-dadd87` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (Rejected), which aligns with probe attack patterns involving network service discovery and port scanning. [E01.record, E03.explanation]
2. The observed protocol is TCP, and the destination port is 12572, which fits probe attack characteristics such as port scanning and network service discovery. [E01.record, E01.class_profile_dst_port]
3. The SHAP explanation highlights features like conn_state=REJ and hist_resp_d as strong supports for the probe class, indicating a high confidence prediction. [E03.explanation, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed traffic exhibits characteristics of a probe attack, including connection rejection, TCP protocol, and a destination port that is not commonly associated with probe attacks. [E05.CAPEC-308#p2, E05.CAPEC-300#p1, E01.record, E01.class_profile_dst_port]
2. The high confidence score from the SHAP model and the alignment with probe attack patterns suggest that the traffic is likely a probe attack targeting network services or port scanning. [E05.ATTACK-T1046#p1, E05.CAPEC-308#p2, E02.prediction, E03.shap_conn_state_REJ]

## Alternative explanations

1. The service field is '-', which is not typical for a probe attack, but this could be due to non-standard services or misconfigured ports.
2. The port 12572 is not commonly used for probe attacks, but it could be a legitimate service or a misconfigured port.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a probe attack, but the exact nature of the attack (e.g., specific service or port) cannot be determined from the available evidence. The service field being '-' adds uncertainty, but it is not conclusive enough to change the overall assessment.

## Limitations

1. The service field being '-' is not conclusive, but it is within the benign reference range for similar traffic patterns.
2. The port 12572 is not commonly used for probe attacks, but it could be a legitimate service or a misconfigured port.

## Recommended response

Monitor the traffic for any changes in the service or port, and consider implementing network service discovery and port scanning prevention measures.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T181419-dadd87-T01` | observation | {"record_id": "C064512", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 12572} |
| E03.explanation | `INV-20261213T181419-dadd87-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.class_profile_dst_port | `INV-20261213T181419-dadd87-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E03.shap_conn_state_REJ | `INV-20261213T181419-dadd87-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E05.CAPEC-308#p2 | `INV-20261213T181419-dadd87-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.CAPEC-300#p1 | `INV-20261213T181419-dadd87-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.ATTACK-T1046#p1 | `INV-20261213T181419-dadd87-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261213T181419-dadd87-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 22978 prompt + 1393 completion tokens, 31.67 s total (0.541 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.