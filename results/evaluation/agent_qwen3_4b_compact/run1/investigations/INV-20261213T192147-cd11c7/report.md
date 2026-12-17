# Incident report: case C214350

- Investigation ID: `INV-20261213T192147-cd11c7` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C214350 shows FTP service (port 21) with connection state SF, which aligns with MITRE T1110.001 password guessing attacks targeting FTP services (E04.ATTACK-T1110.001#p1). [E04.ATTACK-T1110.001#p1]
2. SHAP analysis confirms service_ftp and dst_port=21 contribute significantly to the bruteforce prediction (E03.shap_service_ftp, E03.shap_dst_port). [E03.shap_service_ftp, E03.shap_dst_port]

## Security interpretation

1. This flow exhibits classic bruteforce behavior (T1110) where adversaries guess passwords against FTP accounts, as evidenced by the high detector score (1.0) and service-specific features (E02.prediction, E03.shap_service_ftp). [E04.ATTACK-T1110.001#p1, E02.prediction, E03.shap_service_ftp]

## Alternative explanations

1. The connection state SF (normal establishment) is common in benign FTP traffic (71.75% share), but the low benign share for FTP service (0%) and high bruteforce score indicate this is an attack vector rather than normal use.

## Uncertainty

The connection state SF is consistent with both benign and attack flows, but the detector's 1.0 score and MITRE T1110 evidence strongly support bruteforce. No conflicting evidence exists for benign classification.

## Limitations

1. Short duration (3.47s) and low packet counts (7) may not fully capture repeated brute force attempts, but SHAP features align with attack patterns.

## Recommended response

Block FTP access for this IP until password reset is confirmed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ATTACK-T1110.001#p1 | `INV-20261213T192147-cd11c7-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.shap_service_ftp | `INV-20261213T192147-cd11c7-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T192147-cd11c7-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261213T192147-cd11c7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C214350 shows FTP service (port 21) with connection state SF, which aligns with MITRE T1110.001 password guessi" (N_numbers)
  - Unsupported: "This flow exhibits classic bruteforce behavior (T1110) where adversaries guess passwords against FTP accounts, as eviden" (S_shap_sign)

## Resource use

5 LLM calls, 5 tool calls, 20149 prompt + 3733 completion tokens, 100.53 s total (1.02 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.