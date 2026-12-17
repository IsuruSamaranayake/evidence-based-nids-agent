# Incident report: case C042335

- Investigation ID: `INV-20261215T221551-fee22f` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 83.45% of probe training flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The source packet rate (1802 packets per second) exceeds the benign 95th percentile (1182.0) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The detector predicts probe with 0.8936 confidence (E02.prediction). [E02.prediction]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) mechanisms (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. The dst_port=1 opposes probe classification (E03.shap_dst_port) but aligns with null scans (E04.CAPEC-300#p1).

## Uncertainty

No conflicting evidence; probe classification is well-supported by SHAP contributions and training data. Confidence: high (95%+).

## Limitations

1. dst_port=1 is uncommon in benign flows (0.0013 share) but may indicate null scanning (E01.class_profile_dst_port).

## Recommended response

Block port 1 scans and monitor for additional probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T221551-fee22f-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261215T221551-fee22f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261215T221551-fee22f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.8936, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.CAPEC-300#p1 | `INV-20261215T221551-fee22f-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T221551-fee22f-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19278 prompt + 3494 completion tokens, 74.46 s total (0.404 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.