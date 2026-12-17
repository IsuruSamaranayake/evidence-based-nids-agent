# Incident report: case C158097

- Investigation ID: `INV-20261216T002611-338ebc` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C158097 shows TCP service=ftp (port 21) with connection state SF as observed in E01.record and E05.ZEEK-CONN-STATE-SF#p1 [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. MITRE ATT&CK T1110 describes password guessing attacks targeting FTP services for brute force credential attempts as observed in E04.ATTACK-T1110#p1 [E04.ATTACK-T1110#p1]

## Security interpretation

1. The flow exhibits characteristics of a password guessing attack (bruteforce) as supported by E02.prediction, E03.explanation, and E01.class_profile_service [E04.ATTACK-T1110#p1, E02.prediction, E03.explanation, E01.class_profile_service]

## Alternative explanations

1. No alternative explanations were found

## Uncertainty

No conflicting evidence exists; all metrics align with bruteforce attack profile

## Limitations

1. No evidence of actual password compromise or account lockouts

## Recommended response

Block FTP service (port 21) and implement account lockout policies to prevent credential guessing

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T002611-338ebc-T01` | observation | {"record_id": "C158097", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdtDTaFf", "dst_port": 21} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T002611-338ebc-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261216T002611-338ebc-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261216T002611-338ebc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T002611-338ebc-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E01.class_profile_service | `INV-20261216T002611-338ebc-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20314 prompt + 3226 completion tokens, 57.66 s total (0.414 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.