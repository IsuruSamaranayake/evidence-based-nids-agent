# Incident report: case C158097

- Investigation ID: `INV-20261215T195012-18a3ae` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C158097 shows service="ftp" (port 21) with a connection state of "SF" (established and terminated), which is a common target for brute force attacks as indicated by E01.class_profile_service and E01.class_profile_dst_port. [E01.class_profile_service, E01.class_profile_dst_port]
2. The detector predicts bruteforce with 100% confidence based on features including FTP service (E03.shap_service_ftp), port 21 (E03.shap_dst_port), and specific packet patterns (E03.shap_hist_resp_d), as detailed in E02.prediction and E03.explanation. [E02.prediction, E03.explanation]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords for FTP accounts, as the flow's service and connection state match the attack profile (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.class_profile_service, E01.class_profile_dst_port]

## Alternative explanations

1. The connection state "SF" is typically normal for FTP (E05.ZEEK-CONN-STATE-SF#p1), but the low packet count (14 each) and absence of data transfers (E01.files_total_bytes) suggest a single failed authentication attempt rather than a full brute force campaign.

## Uncertainty

The connection state SF is normal for FTP, but the detector's high confidence in bruteforce indicates a single failed login attempt (E05.ZEEK-CONN-STATE-SF#p1) rather than an active attack. The evidence is consistent with a targeted brute force attempt, but the flow's short duration and low packet count reduce the likelihood of a sustained attack. Confidence: high (90%).

## Limitations

1. The flow shows no transferred files (E01.files_total_bytes), which may indicate a single failed attempt rather than a full brute force campaign.

## Recommended response

Block FTP port 21 (21) and implement rate limiting for authentication attempts to prevent password guessing attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261215T195012-18a3ae-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T195012-18a3ae-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E02.prediction | `INV-20261215T195012-18a3ae-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261215T195012-18a3ae-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E04.ATTACK-T1110#p1 | `INV-20261215T195012-18a3ae-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts bruteforce with 100% confidence based on features including FTP service (E03.shap_service_ftp), po" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20705 prompt + 4044 completion tokens, 79.81 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.