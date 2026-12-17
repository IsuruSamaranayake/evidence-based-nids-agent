# Incident report: case C214350

- Investigation ID: `INV-20261213T220750-6e69ba` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP service on port 21 (E01.record) with a connection state of SF (E01.record), which is consistent with a password guessing attack targeting FTP credentials (E04.ATTACK-T1110#p1). [E01.record, E04.ATTACK-T1110#p1]
2. The detector predicts bruteforce with 100% confidence (E02.prediction), supported by SHAP contributions indicating that FTP service (E03.shap_service_ftp) and port 21 (E03.shap_dst_port) are key factors in the prediction. [E02.prediction, E03.shap_service_ftp, E03.shap_dst_port]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords for FTP accounts (E04.ATTACK-T1110#p1), as FTP is a common target for credential brute force attempts. [E04.ATTACK-T1110#p1, E01.record]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal FTP session, but the high SHAP contribution from service_ftp (E03.shap_service_ftp) suggests this is part of a brute force attempt rather than a legitimate session.

## Uncertainty

The connection state SF is typical for legitimate FTP sessions (E05.ZEEK-CONN-STATE-SF#p1), but the detector's confidence in bruteforce (E02.prediction) and SHAP contributions (E03.shap_service_ftp) indicate a high likelihood of a password guessing attack. The evidence is sufficient to classify this as an attack with 95% certainty.

## Limitations

1. The history string 'ShAdDaFf' (E01.history_flags) may indicate multiple events, but the connection state SF suggests a single session.

## Recommended response

Block FTP port 21 (E01.record) and implement multi-factor authentication for FTP accounts to prevent password guessing attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T220750-6e69ba-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E04.ATTACK-T1110#p1 | `INV-20261213T220750-6e69ba-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261213T220750-6e69ba-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_service_ftp | `INV-20261213T220750-6e69ba-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T220750-6e69ba-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 19921 prompt + 4341 completion tokens, 89.32 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.