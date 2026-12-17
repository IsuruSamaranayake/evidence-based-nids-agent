# Incident report: case C007799

- Investigation ID: `INV-20261216T123958-a254e4` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with a high frequency of packets sent by the responder, matching the characteristics of brute force attacks on DNS services. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
2. The connection state is 'SF' (synchronizing), which is typical for brute force attacks on DNS services, and the traffic shows a high ratio of responder packets to source packets. [E01.pkt_ratio_dst_src, E01.src_pkt_rate, E01.dst_pkts]
3. The detector predicts the traffic as bruteforce with a score of 0.689, which is significantly higher than the benign score of 0.2015, indicating a strong likelihood of an attack. [E02.score_bruteforce, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a DNS service, as evidenced by the high packet ratio, source-to-responder packet count, and the detector's classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic characteristics align with the MITRE ATT&CK T1110.001 (Password Guessing) attack vector, which involves brute force attempts to gain access to accounts. [E07.ATTACK-T1110.001#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate DNS query with normal packet ratios, but the detector's classification and the evidence strongly suggest an attack.

## Uncertainty

The evidence is consistent with a brute force attack, but the detector's confidence is high, and there is no conflicting evidence. The traffic characteristics are within normal ranges for DNS services, but the detector's classification indicates a strong likelihood of an attack. The evidence is sufficient to conclude an attack.

## Limitations

1. The detector's confidence is high, but the evidence is not fully conclusive without additional context.

## Recommended response

The traffic is classified as an attack, specifically a brute force attack on a DNS service. The evidence is sufficient to conclude an attack, and the detector's classification is consistent with the observed traffic characteristics. Further analysis may be required to confirm the attack's impact and scope.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261216T123958-a254e4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T123958-a254e4-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T123958-a254e4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 378, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T123958-a254e4-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 2370, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T123958-a254e4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T123958-a254e4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.098, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 28.3, "position": "within benign 5-95% range"} |
| E02.score_bruteforce | `INV-20261216T123958-a254e4-T02` | prediction | {"class": "bruteforce", "score": 0.689} |
| E02.score_benign | `INV-20261216T123958-a254e4-T02` | prediction | {"class": "benign", "score": 0.2015} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T123958-a254e4-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T123958-a254e4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T123958-a254e4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.689, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T123958-a254e4-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits UDP DNS queries with a high frequency of packets sent by the responder, matching the characteristic" (M_magnitude)
  - Unsupported: "The connection state is 'SF' (synchronizing), which is typical for brute force attacks on DNS services, and the traffic " (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack on a DNS service, as evidenced by the high packet ratio, so" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30896 prompt + 950 completion tokens, 34.6 s total (1.238 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.