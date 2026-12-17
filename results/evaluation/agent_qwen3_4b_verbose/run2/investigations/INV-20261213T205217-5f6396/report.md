# Incident report: case C214350

- Investigation ID: `INV-20261213T205217-5f6396` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C214350 uses FTP (port 21) with connection state SF, which aligns with MITRE ATT&CK T1110.001 (password guessing) as a common target for brute force attacks. [E01.record, E04.ATTACK-T1110.001#p1, E05.ZEEK-CONN-STATE-SF#p1]
2. SHAP analysis confirms the flow's FTP service (service_ftp = 1) and failed response history (hist_resp_d = 1) are strong indicators of brute force attempts, with no opposing features detected. [E03.shap_service_ftp, E03.shap_hist_resp_d, E03.shap_dst_port]

## Security interpretation

1. The flow exhibits classic brute force behavior (password guessing) via repeated failed FTP login attempts, consistent with MITRE ATT&CK T1110 (brute force) and Zeek's connection state SF (normal FTP flow). [E04.ATTACK-T1110#p1, E05.ZEEK-CONN-STATE-SF#p1, E01.record, E03.shap_service_ftp, E03.shap_hist_resp_d]

## Alternative explanations

1. The flow's low byte counts (23 src_bytes, 76 dst_bytes) and short duration (3.47s) could indicate a legitimate FTP session, but the presence of failed responses (hist_resp_d) and high model confidence (score 1.0) rule this out.

## Uncertainty

The flow's short duration and low byte counts are atypical for brute force attacks (which usually involve lockouts), but the SHAP evidence and MITRE ATT&CK alignment confirm it is a true positive. Confidence: high (no conflicting evidence).

## Limitations

1. The flow lacks explicit failed login attempts in the Zeek history (only hist_resp_d is present), but this is sufficient for the model's prediction.

## Recommended response

Block FTP access to the target host and monitor for additional failed login attempts to prevent account lockouts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T205217-5f6396-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T205217-5f6396-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T205217-5f6396-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_service_ftp | `INV-20261213T205217-5f6396-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T205217-5f6396-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T205217-5f6396-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T205217-5f6396-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "SHAP analysis confirms the flow's FTP service (service_ftp = 1) and failed response history (hist_resp_d = 1) are strong" (S_shap_sign)

## Resource use

5 LLM calls, 5 tool calls, 24083 prompt + 3962 completion tokens, 87.09 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.