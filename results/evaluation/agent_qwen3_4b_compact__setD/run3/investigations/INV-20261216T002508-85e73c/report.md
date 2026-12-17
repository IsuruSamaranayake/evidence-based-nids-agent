# Incident report: case C124357

- Investigation ID: `INV-20261216T002508-85e73c` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C124357 exhibits a connection state of SF (normal establishment and termination) as documented in E05.ZEEK-CONN-STATE-SF#p1 and E01.conn_state="SF" as observed in E01.record [E05.ZEEK-CONN-STATE-SF#p1, E01.record]
2. The flow shows high confidence (0.9919) for bruteforce classification with SHAP contributions from repeated server responses (hist_resp_r/d) and elevated packet ratios (1.556) as documented in E03.shap_hist_resp_r, E03.shap_hist_resp_d, E03.shap_pkt_ratio_dst_src [E03.shap_hist_resp_r, E03.shap_hist_resp_d, E03.shap_pkt_ratio_dst_src]

## Security interpretation

1. The observed behavior aligns with MITRE ATT&CK T1110.001 password guessing attacks where adversaries systematically guess credentials, as documented in E04.ATTACK-T1110.001#p1 and E04.ATTACK-T1110#p1 [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E01.record]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence observed; all features align with bruteforce behavior as documented in E03.shap_*, E04.ATTACK-T1110.001#p1, and E05.ZEEK-CONN-STATE-SF#p1. Confidence is high (0.9919) with no evidence of benign misclassification.

## Limitations

1. No evidence of actual password compromise or account lockouts

## Recommended response

Block port 443 for the source IP and implement rate limiting on web authentication services

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T002508-85e73c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261216T002508-85e73c-T01` | observation | {"record_id": "C124357", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadtfFrT", "dst_port": 443} |
| E03.shap_hist_resp_r | `INV-20261216T002508-85e73c-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0624, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T002508-85e73c-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0476, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261216T002508-85e73c-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.556, "contribution": 0.0469, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261216T002508-85e73c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110#p1 | `INV-20261216T002508-85e73c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19712 prompt + 3681 completion tokens, 63.57 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.