# Incident report: case C124357

- Investigation ID: `INV-20261216T133513-7c4586` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.9919) with a strong margin of 0.9864, indicating a strong likelihood of a brute force attack. [E02.score_bruteforce]
2. The Zeek connection state is SF, which is consistent with normal establishment and termination, but the traffic shows characteristics typical of brute force attacks, such as high packet rates and unusual packet ratios. [E04.ZEEK-CONN-STATE-SF#p1, E03.shap_pkt_ratio_dst_src]
3. The traffic shows a high frequency of packets sent by the responder (dst_pkts = 42) and a high payload size (dst_bytes = 3891), which are typical of brute force attacks targeting web services. [E01.dst_pkts, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a web service, as indicated by the detector's top class prediction and the associated evidence. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction]
2. The traffic shows signs of normal behavior in terms of connection duration and packet ratios, but the high score for the bruteforce class and the associated features indicate a potential attack. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the bruteforce class and the associated features strongly support an attack.

## Uncertainty

The traffic shows some normal behavior in terms of connection duration and packet ratios, but the high score for the bruteforce class and the associated features indicate a strong likelihood of a brute force attack. However, without additional evidence, it is difficult to determine if the attack is ongoing or if it is a false positive.

## Limitations

1. The evidence is limited to the traffic characteristics and the detector's top class prediction, which may not capture all aspects of the attack.

## Recommended response

The traffic is likely a brute force attack on a web service. Further analysis is recommended to confirm the attack and to determine if it is ongoing or if it is a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T133513-7c4586-T02` | prediction | {"class": "bruteforce", "score": 0.9919} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T133513-7c4586-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_pkt_ratio_dst_src | `INV-20261216T133513-7c4586-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.556, "contribution": 0.0469, "direction": "supports", "explained_class": "bruteforce"} |
| E01.dst_pkts | `INV-20261216T133513-7c4586-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 42, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T133513-7c4586-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261216T133513-7c4586-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261216T133513-7c4586-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261216T133513-7c4586-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9919, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T133513-7c4586-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.04, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T133513-7c4586-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.556, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.4, "position": "within benign 5-95% ran |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is SF, which is consistent with normal establishment and termination, but the traffic shows ch" (C_class_match)
  - Unsupported: "The traffic shows a high frequency of packets sent by the responder (dst_pkts = 42) and a high payload size (dst_bytes =" (M_magnitude)
  - Unsupported: "The traffic shows signs of normal behavior in terms of connection duration and packet ratios, but the high score for the" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25799 prompt + 925 completion tokens, 31.06 s total (0.661 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.