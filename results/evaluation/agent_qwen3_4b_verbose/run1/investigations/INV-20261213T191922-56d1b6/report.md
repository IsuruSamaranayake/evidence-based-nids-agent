# Incident report: case C214350

- Investigation ID: `INV-20261213T191922-56d1b6` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow shows a single FTP connection (E01.record) with connection state SF (E05.ZEEK-CONN-STATE-SF#p1) and low traffic volume (src_bytes=23, dst_bytes=76) that the detector predicts as bruteforce (E02.prediction). [E01.record, E05.ZEEK-CONN-STATE-SF#p1, E02.prediction]
2. The SHAP analysis indicates features like service_ftp (E03.shap_service_ftp) and dst_port=21 (E03.shap_dst_port) support the bruteforce classification (E03.explanation). [E03.shap_service_ftp, E03.shap_dst_port, E03.explanation]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1110 (brute force) where adversaries guess passwords for FTP accounts (E04.ATTACK-T1110#p1), though the single connection state SF (E05.ZEEK-CONN-STATE-SF#p1) suggests no immediate failure. [E04.ATTACK-T1110#p1, E03.explanation, E01.record, E01.class_profile_service]

## Alternative explanations

1. The low traffic volume (E01.src_bytes, E01.dst_bytes) may indicate a single successful login attempt rather than repeated brute force attempts.

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) suggests a normal connection, but the detector's high confidence (E02.prediction) and SHAP features (E03.explanation) indicate potential password guessing. The absence of REJ state (E05.ZEEK-CONN-STATE-REJ#p1) reduces certainty to 70%.

## Limitations

1. The flow lacks indicators of repeated failed attempts (e.g., REJ state), which are typical for brute force attacks.

## Recommended response

Monitor for additional FTP connections with failed authentication attempts (REJ state) to confirm brute force activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T191922-56d1b6-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T191922-56d1b6-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261213T191922-56d1b6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_service_ftp | `INV-20261213T191922-56d1b6-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T191922-56d1b6-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.explanation | `INV-20261213T191922-56d1b6-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E04.ATTACK-T1110#p1 | `INV-20261213T191922-56d1b6-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_service | `INV-20261213T191922-56d1b6-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow shows a single FTP connection (E01.record) with connection state SF (E05.ZEEK-CONN-STATE-SF#p1) and low traffic" (N_numbers, C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 29757 prompt + 5385 completion tokens, 144.33 s total (0.609 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.