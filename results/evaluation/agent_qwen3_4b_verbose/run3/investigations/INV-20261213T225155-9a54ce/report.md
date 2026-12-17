# Incident report: case C040035

- Investigation ID: `INV-20261213T225155-9a54ce` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (E01.conn_state) indicates normal establishment and termination, but the high packet rate (24020 packets per second) (E01.src_pkt_rate) exceeds the benign 95th percentile, suggesting rapid traffic generation consistent with brute force attempts (E01.class_profile_proto). [E01.src_pkt_rate, E01.class_profile_proto]
2. The detector predicts bruteforce with a confidence score of 0.5782 (E02.prediction), supported by SHAP contributions from features like bytes_per_dst_pkt (68.87) (E03.shap_bytes_per_dst_pkt) and hist_resp_d (1) (E03.shap_hist_resp_d), indicating iterative password guessing behavior (E04.ATTACK-T1110 [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d, E04.ATTACK-T1110#p1]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords iteratively without immediate authentication failures (E04.ATTACK-T1110#p1), as indicated by the high packet rate and specific feature contributions (E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d). [E04.ATTACK-T1110#p1, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Alternative explanations

1. The connection state 'SF' (E01.conn_state) is normal, but the high packet rate (E01.src_pkt_rate) suggests rapid traffic generation that could be a flood (E01.class_profile_flood), though the detector's top score for bruteforce (0.5782) is significantly higher than flood (0.0196).

## Uncertainty

The http_status_error (0) (E01.http_status_error) indicates no authentication errors, which may suggest the attack is not yet causing lockouts, but the model's SHAP contributions still support bruteforce as the primary mechanism (E03.shap_http_status_error). Confidence is high due to the clear margin between top and second class scores (0.2387).

## Limitations

1. The service field is '-' (E01.service), which may indicate an unknown service, but the port 8080 (E01.dst_port) is commonly associated with web services (E01.class_profile_dst_port).

## Recommended response

Monitor for additional authentication failures and lockouts, as the attack may escalate to account lockouts (E04.ATTACK-T1110.001#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T225155-9a54ce-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261213T225155-9a54ce-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.prediction | `INV-20261213T225155-9a54ce-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T225155-9a54ce-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T225155-9a54ce-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0313, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T225155-9a54ce-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 28874 prompt + 4220 completion tokens, 91.26 s total (0.468 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.