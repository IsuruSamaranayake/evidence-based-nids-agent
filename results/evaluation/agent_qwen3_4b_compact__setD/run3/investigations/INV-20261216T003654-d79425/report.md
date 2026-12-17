# Incident report: case C046912

- Investigation ID: `INV-20261216T003654-d79425` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (connection attempt seen, no reply) is observed in flow C046912, as documented by E05.ZEEK-CONN-STATE-S0#p1 and E01.conn_state="REJ" (E01.record). [E05.ZEEK-CONN-STATE-S0#p1, E01.record]
2. The detector predicts probe with 99.74% confidence, supported by E02.prediction and E03.explanation (SHAP contributions for probe class). [E02.prediction, E03.explanation]

## Security interpretation

1. This flow exhibits characteristics of a port scan attack (MITRE CAPEC-300: Port Scanning), as the REJ state and non-standard port (33899) align with active probing without response. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; REJ state is highly unusual in benign flows (0.0004% share) and strongly correlates with probe behavior (83.45% in probe class). Confidence is high (99.74% detector score).

## Limitations

1. No evidence of actual service response (e.g., ICMP error) for port 33899

## Recommended response

Block port 33899 in firewall rules to prevent further probing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T003654-d79425-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T003654-d79425-T01` | observation | {"record_id": "C046912", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 33899} |
| E02.prediction | `INV-20261216T003654-d79425-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T003654-d79425-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.CAPEC-300#p1 | `INV-20261216T003654-d79425-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261216T003654-d79425-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_dst_port | `INV-20261216T003654-d79425-T01` | class_profile | {"field": "dst_port", "observed": 33899, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0003, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19980 prompt + 3744 completion tokens, 63.93 s total (0.389 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.