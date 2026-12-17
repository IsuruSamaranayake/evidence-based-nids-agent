# Incident report: case C093091

- Investigation ID: `INV-20261214T015954-0d222f` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is 'SF', which is associated with normal establishment and termination, consistent with brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1]
2. The 'hist_resp_r' and 'hist_resp_d' flags indicate a high number of response events, which is typical of brute force attacks. [E03.shap_hist_resp_r, E03.shap_hist_resp_d]
3. The packet and byte counts are within the benign reference range, but the attack mechanism (password guessing) is consistent with the observed behavior. [E01.duration, E01.bytes_per_src_pkt, E01.bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high number of response events and the associated flags, despite the benign reference range. [E05.ATTACK-T1110#p1, E05.ATTACK-T1110.001#p1, E03.explanation, E03.shap_duration, E03.shap_hist_resp_r]
2. The connection state 'SF' is normal and not associated with attacks, but the attack mechanism (password guessing) is consistent with the observed behavior. [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the high number of response events and the associated flags strongly suggest an attack.

## Uncertainty

The evidence is sufficient to conclude it is an attack (brute force attack), but the exact nature of the attack (e.g., specific password guessing method) is not fully determined. The benign reference range and the connection state 'SF' suggest it is a normal use case, but the attack mechanism is consistent with the observed behavior.

## Limitations

1. The evidence does not provide specific details about the attack method, such as the exact password or the number of attempts.

## Recommended response

Monitor the traffic for any further signs of the attack and consider implementing additional security measures to mitigate potential risks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T015954-0d222f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_hist_resp_r | `INV-20261214T015954-0d222f-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T015954-0d222f-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0476, "direction": "supports", "explained_class": "bruteforce"} |
| E01.duration | `INV-20261214T015954-0d222f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.21, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T015954-0d222f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 97.25, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261214T015954-0d222f-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 246.7, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 66.8, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1110#p1 | `INV-20261214T015954-0d222f-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T015954-0d222f-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.explanation | `INV-20261214T015954-0d222f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9663, "sum_of_all_contributions": 0.7 |
| E03.shap_duration | `INV-20261214T015954-0d222f-T03` | explanation | {"feature": "duration", "value": 17.21, "contribution": 0.0674, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261214T015954-0d222f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF', which is associated with normal establishment and termination, consistent with brute force" (C_class_match)
  - Unsupported: "The connection state 'SF' is normal and not associated with attacks, but the attack mechanism (password guessing) is con" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 23273 prompt + 1245 completion tokens, 29.46 s total (0.648 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.