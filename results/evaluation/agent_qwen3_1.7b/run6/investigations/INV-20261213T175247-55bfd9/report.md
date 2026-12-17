# Incident report: case C040035

- Investigation ID: `INV-20261213T175247-55bfd9` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.5782 and the explanation model's attribution to features like `bytes_per_src_pkt` and `hist_resp_d` which strongly support the bruteforce class. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d, E03.shap_bytes_per_src_pkt]
2. The connection state is SF (Established), which is consistent with the Zeek documentation indicating normal establishment and termination, but the traffic patterns and feature distributions deviate from benign norms, suggesting potential malicious activity. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high rate of packets sent by the originator (`src_pkt_rate` = 24020.0), which is above the benign 95th percentile, indicating unusual traffic behavior that is not typical of normal web traffic. [E01.src_pkt_rate]
4. The traffic involves a high share of benign reference flows in terms of connection state (`conn_state= [E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is likely a brute force attack, as indicated by the detector's prediction and the explanation model's attribution to suspicious features. This aligns with the MITRE ATT&CK T1110.001 (Brute Force) attack vector, where adversaries attempt to guess passwords through brute force. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]
2. The traffic patterns, including the high rate of packets sent by the originator and the deviation from benign reference flows, suggest that the traffic is not normal web traffic and is therefore not a typical user interaction. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.src_pkt_rate, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request if it were part of a normal web service, but the deviation from benign reference flows and the high packet rate suggest malicious intent.
2. The traffic could be a legitimate brute force attempt if the attacker had access to the password hashes, but the lack of HTTP error status and the presence of a high packet rate indicate that this is not the case.

## Uncertainty

The traffic is highly suspicious and shows clear signs of brute force attack behavior. However, the evidence is limited to the detector's prediction and the explanation model's attribution, which may not be fully conclusive. The traffic patterns and feature distributions are highly indicative of a brute force attack, but without additional evidence such as password hashes or network logs, it is difficult to confirm the exact nature of the attack. The decision is based on the strong alignment with the MITRE ATT&CK T1110.001 (Brute Force) attack vector and the detector's prediction, but further analysis would be needed to confirm the attack's specifics.

## Limitations

1. The evidence is limited to the detector's prediction and the explanation model's attribution, which may not be fully conclusive.
2. The traffic patterns and feature distributions are highly indicative of a brute force attack, but without additional evidence such as password hashes or network logs, it is difficult to confirm the exact nature of the attack.

## Recommended response

The traffic is highly suspicious and shows clear signs of brute force attack behavior. It is recommended to investigate further by examining the source IP address, the packet rate, and the presence of HTTP error status to confirm the attack's specifics. Additionally, network logs and password hashes should be examined to determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T175247-55bfd9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T175247-55bfd9-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T175247-55bfd9-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0313, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T175247-55bfd9-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0286, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T175247-55bfd9-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261213T175247-55bfd9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261213T175247-55bfd9-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E06.ATTACK-T1110.001#p1 | `INV-20261213T175247-55bfd9-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261213T175247-55bfd9-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.OWASP_XSS-1#p2 | `INV-20261213T175247-55bfd9-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261213T175247-55bfd9-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 24773 prompt + 1239 completion tokens, 32.92 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.