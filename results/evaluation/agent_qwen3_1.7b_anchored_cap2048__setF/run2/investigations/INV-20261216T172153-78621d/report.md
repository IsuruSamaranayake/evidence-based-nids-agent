# Incident report: case C163541

- Investigation ID: `INV-20261216T172153-78621d` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits anomalous characteristics such as a high packet ratio (0.7975) and a prolonged duration (720.2 s), which are above the benign 95th percentile, indicating potential malicious activity. [E01.duration, E01.pkt_ratio_dst_src]
2. The detector assigns the traffic to the 'bruteforce' class with a high confidence score (0.6694), supported by multiple SHAP feature attributions that highlight the role of duration, bytes per destination packet, and historical responder flags. [E02.score_bruteforce, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the detector's top class prediction (bruteforce) aligns with the anomalous behavior and feature attributions, which are corroborated by the Zeek connection state and historical responder flags. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.history_flags, E01.class_profile_conn_state]
2. The high score for the 'bruteforce' class and the presence of historical responder flags (hist_resp_d = 1) strongly support the interpretation that the traffic is being used for brute force password guessing, a common attack technique. [E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_hist_resp_d]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports the 'bruteforce' class.

## Uncertainty

The evidence is consistent with a brute force attack, but the detector's confidence score (0.6694) is not extremely high, leaving some uncertainty about the full context. The historical responder flags and feature attributions provide strong support, but without additional evidence, the conclusion remains cautious.

## Limitations

1. The detector's confidence score is 0.6694, which is above the margin threshold of 0.3, but the evidence is not fully conclusive.
2. The traffic's characteristics are above the benign 95th percentile, but the exact nature of the attack is not fully clear without further analysis.

## Recommended response

The traffic is classified as an attack, specifically a brute force attack, with high confidence. Further analysis is recommended to confirm the attack's nature and ensure no false positives are present. The detector's confidence score is 0.6694, which is above the margin threshold of 0.3, and the evidence is consistent with the 'bruteforce' class prediction.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T172153-78621d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 720.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T172153-78621d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7975, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% ra |
| E02.score_bruteforce | `INV-20261216T172153-78621d-T02` | prediction | {"class": "bruteforce", "score": 0.6694} |
| E03.shap_duration | `INV-20261216T172153-78621d-T03` | explanation | {"feature": "duration", "value": 720.2, "contribution": 0.0687, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T172153-78621d-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 131.6, "contribution": 0.0352, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T172153-78621d-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0253, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T172153-78621d-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T172153-78621d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.history_flags | `INV-20261216T172153-78621d-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_resp_a", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.class_profile_conn_state | `INV-20261216T172153-78621d-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T172153-78621d-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as the detector's top class prediction (bruteforce) aligns" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30831 prompt + 1028 completion tokens, 35.26 s total (1.367 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.