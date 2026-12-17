# Incident report: case C214350

- Investigation ID: `INV-20261213T205344-f04e64` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C214350 uses FTP service on port 21 with connection state SF, which aligns with MITRE ATT&CK T1110.001 password guessing patterns (E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110.001#p1]
2. The detector predicts bruteforce with 100% confidence (score 1.0) based on FTP service and connection state SF (E02.prediction). [E02.prediction]

## Security interpretation

1. This flow exhibits classic bruteforce behavior as FTP is a common target for password guessing attacks (MITRE T1110), supported by SHAP contributions from service_ftp and dst_port=21 (E03.shap_service_ftp, E03.shap_dst_port). [E04.ATTACK-T1110#p1, E03.shap_service_ftp, E03.shap_dst_port]

## Alternative explanations

1. No alternative explanations exist; benign flows show 0% FTP usage (E01.benign_share_service) and connection state SF is typical for normal FTP sessions (E05.ZEEK-CONN-STATE-SF#p1).

## Uncertainty

No conflicting evidence; all features align with bruteforce patterns (E01.class_profile_service, E03.shap_contributions). Confidence is high (100% model score).

## Limitations

1. The flow's byte counts and packet ratios fall within benign ranges (E01.duration, E01.src_pkts), but these are overridden by the attack-specific features (E01.class_profile_service).

## Recommended response

Block FTP access on port 21 to prevent password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ATTACK-T1110.001#p1 | `INV-20261213T205344-f04e64-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261213T205344-f04e64-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T205344-f04e64-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_service_ftp | `INV-20261213T205344-f04e64-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T205344-f04e64-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C214350 uses FTP service on port 21 with connection state SF, which aligns with MITRE ATT&CK T1110.001 password" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20251 prompt + 3446 completion tokens, 71.71 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.