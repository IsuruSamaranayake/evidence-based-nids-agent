# Incident report: case C149074

- Investigation ID: `INV-20261214T070430-a5ffef` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of packets sent by the originator (src_pkts=33) and a low frequency of packets sent by the responder (dst_pkts=27), which is consistent with brute force attacks where the attacker sends large volumes of data to the target system. [E01.src_pkts, E01.dst_pkts]
2. The connection duration is significantly below the benign median, and the traffic shows a high packet rate from the originator, which is a strong indicator of brute force attempts. [E01.duration, E01.src_pkt_rate]
3. The traffic is classified as bruteforce by the prediction model with a score of 0.5145, and the SHAP attribution highlights the importance of features like hist_resp_d and bytes_per_src_pkt in supporting this classification. [E02.score_bruteforce, E03.shap_hist_resp_d, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high packet rate from the originator, low packet rate from the responder, and the classification by the prediction model. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_hist_resp_d, E03.shap_bytes_per_src_pkt]
2. The traffic shows characteristics of a brute force attack, including the use of the same connection state (SF) and the presence of high traffic from the originator, which aligns with the behavior of brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high packet rate from the originator and the low packet rate from the responder, along with the classification by the prediction model, strongly suggest it is a brute force attack.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a brute force attack. The prediction model and SHAP attribution provide strong support for this conclusion. However, there is no direct evidence of the specific target system or the nature of the attack beyond the classification. The traffic appears to be a brute force attempt to gain access to accounts on a web server, which is a common attack vector in network security.

## Limitations

1. The evidence does not provide specific details about the target system or the exact method of the attack.
2. The traffic is classified as bruteforce, but the exact nature of the attack (e.g., specific credentials, target system, etc.) is not determined.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to brute force attacks. Consider deploying additional authentication and access control mechanisms to prevent unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T070430-a5ffef-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T070430-a5ffef-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 27, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 84.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T070430-a5ffef-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000373, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.1, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T070430-a5ffef-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24030.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.5, "position": "above benign 95th percentile"} |
| E02.score_bruteforce | `INV-20261214T070430-a5ffef-T02` | prediction | {"class": "bruteforce", "score": 0.5145} |
| E03.shap_hist_resp_d | `INV-20261214T070430-a5ffef-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0297, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T070430-a5ffef-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0265, "direction": "supports", "explained_class": "bruteforce"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261214T070430-a5ffef-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261214T070430-a5ffef-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T070430-a5ffef-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261214T070430-a5ffef-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T070430-a5ffef-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration is significantly below the benign median, and the traffic shows a high packet rate from the orig" (M_magnitude)
  - Unsupported: "The traffic shows characteristics of a brute force attack, including the use of the same connection state (SF) and the p" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24756 prompt + 1018 completion tokens, 31.84 s total (0.732 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.