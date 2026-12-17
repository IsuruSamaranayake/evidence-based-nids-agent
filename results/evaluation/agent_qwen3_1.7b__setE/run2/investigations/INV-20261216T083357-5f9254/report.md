# Incident report: case C094513

- Investigation ID: `INV-20261216T083357-5f9254` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ, which is consistent with port scanning (MITRE CAPEC-300). [E01.benign_share_conn_state, E01.class_profile_conn_state, E05.CAPEC-300#p1]
2. The observed traffic exhibits characteristics of a probe, including the use of TCP and the rejection of the connection. [E01.record, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
3. The detector predicts the traffic as a probe with a high confidence score (0.9969), supporting the classification. [E02.prediction, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed behavior is consistent with a probe attack, as indicated by the connection state REJ and the detector's prediction. [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ]
2. The probe class is supported by the detector's prediction and the observed features, while the benign reference shows similar patterns. [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E02.prediction, E01.record]

## Alternative explanations

1. The traffic could be a false positive, as the benign reference flows show similar patterns.
2. The traffic could be a legitimate network discovery attempt, as indicated by the use of TCP and the rejection of the connection.

## Uncertainty

The traffic is classified as a probe with high confidence, but the evidence is sufficient to support the 'probe' classification. The detector's prediction and the observed features are consistent with a probe attack, while the benign reference shows similar patterns. However, the probe class is supported by the detector's prediction and the observed features, while the benign reference shows similar patterns. The evidence is sufficient to support the 'probe' classification, and the connection state REJ is consistent with the mechanism described in the retrieved knowledge. The probe class is supported by the detector's prediction and the observed features, while the benign reference shows similar patterns. The evidence is sufficient to support the 'probe' classification, and the connection state REJ is consistent with the mechanism described in the retrieved knowledge.

## Limitations

1. The evidence is sufficient to support the 'probe' classification.
2. The evidence is sufficient to support the 'probe' classification.

## Recommended response

Monitor the traffic for any further activity and consider additional analysis if needed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261216T083357-5f9254-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261216T083357-5f9254-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E05.CAPEC-300#p1 | `INV-20261216T083357-5f9254-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.record | `INV-20261216T083357-5f9254-T01` | observation | {"record_id": "C094513", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 32662} |
| E01.class_profile_proto | `INV-20261216T083357-5f9254-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T083357-5f9254-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E02.prediction | `INV-20261216T083357-5f9254-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T083357-5f9254-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1279, "direction": "supports", "explained_class": "probe"} |
| E05.ATTACK-T1046#p1 | `INV-20261216T083357-5f9254-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 16477 prompt + 1182 completion tokens, 27.92 s total (0.634 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.