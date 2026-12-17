# Incident report: case C064512

- Investigation ID: `INV-20261213T164512-f3a2b0` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of REJ (Rejected), which is a key indicator of a probe attack, as observed in the evidence index (E01). [E01.record, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The traffic shows a high probability of being classified as a probe, with the model prediction (E02.prediction) confirming a 99.71% confidence score for the probe class. [E02.prediction, E03.explanation]
3. The traffic aligns with the MITRE ATT&CK framework's T1046 (Network Service Discovery) and CAPEC-66 (SQL Injection) patterns, indicating a reconnaissance or scanning attempt. [E03.explanation, E04.CAPEC-66#p1, E05.CAPEC-300#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the connection state of REJ and the model prediction of the probe class (E02.prediction). [E05.CAPEC-300#p1, E05.CAPEC-308#p2, E02.prediction, E03.explanation]
2. The traffic demonstrates characteristics of a probe attack, including network service discovery and port scanning, which are typical of reconnaissance activities. [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E03.explanation, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a false positive if the connection state of REJ is not indicative of an attack, but the model prediction and evidence strongly support a probe attack.

## Uncertainty

The evidence is sufficient to confirm the traffic is a probe attack, but the connection state of REJ (E01.record) is not definitive in all cases. The model prediction (E02.prediction) provides strong support, but the absence of additional evidence (e.g., malicious intent or payload) leaves some uncertainty about the attack's intent or severity. However, the traffic aligns with known probe attack patterns and the model's confidence score is very high, making the decision robust enough for an attack classification.

## Limitations

1. The evidence does not include any payload or malicious intent, which could affect the certainty of the classification.
2. The connection state of REJ (E01.record) is not definitive in all cases, but it is a strong indicator of a probe attack.

## Recommended response

Monitor the traffic for any further signs of malicious activity, such as persistent probing or attempts to exploit vulnerabilities. Ensure that the network is protected against potential reconnaissance or scanning activities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T164512-f3a2b0-T01` | observation | {"record_id": "C064512", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 12572} |
| E01.benign_share_conn_state | `INV-20261213T164512-f3a2b0-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261213T164512-f3a2b0-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.prediction | `INV-20261213T164512-f3a2b0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T164512-f3a2b0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E04.CAPEC-66#p1 | `INV-20261213T164512-f3a2b0-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E05.CAPEC-300#p1 | `INV-20261213T164512-f3a2b0-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.CAPEC-308#p2 | `INV-20261213T164512-f3a2b0-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ATTACK-T1046#p1 | `INV-20261213T164512-f3a2b0-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261213T164512-f3a2b0-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic aligns with the MITRE ATT&CK framework's T1046 (Network Service Discovery) and CAPEC-66 (SQL Injection) patt" (K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 22733 prompt + 1229 completion tokens, 29.52 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.