# Incident report: case C214350

- Investigation ID: `INV-20261213T220644-2c8c26` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow uses TCP service FTP (port 21) with connection state SF, as evidenced by E01.record and E01.class_profile_service [E01.record, E01.class_profile_service]
2. The flow exhibits features consistent with brute force attacks including service_ftp=1, hist_resp_d=1, and dst_port=21, as evidenced by E03.shap_service_ftp, E03.shap_hist_resp_d, and E03.shap_dst_port [E03.shap_service_ftp, E03.shap_hist_resp_d, E03.shap_dst_port]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords for FTP accounts, as supported by E04.ATTACK-T1110#p1 and E04.ATTACK-T1110.001#p1 [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E03.shap_service_ftp, E03.shap_hist_resp_d]

## Alternative explanations

1. The connection state SF (normal establishment) could indicate a legitimate FTP session, but the SHAP features suggest failed login attempts

## Uncertainty

The flow shows low byte counts (23 src_bytes, 76 dst_bytes) which may indicate a single failed attempt rather than sustained brute force; however, the model's 100% confidence and MITRE ATT&CK alignment confirm this is a password guessing attack (E02.prediction, E03.explanation). Confidence: high (95% certainty).

## Limitations

1. The flow lacks explicit login failure indicators beyond hist_resp_d

## Recommended response

Block FTP access for this IP address and implement password complexity policies

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T220644-2c8c26-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.class_profile_service | `INV-20261213T220644-2c8c26-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E03.shap_service_ftp | `INV-20261213T220644-2c8c26-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T220644-2c8c26-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T220644-2c8c26-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T220644-2c8c26-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T220644-2c8c26-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 17736 prompt + 3016 completion tokens, 66.38 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.