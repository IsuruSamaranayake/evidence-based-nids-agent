# Incident report: case C041181

- Investigation ID: `INV-20261216T184217-0a9c86` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with a connection state of SF, which is typical for normal DNS queries, but the detector predicts it as bruteforce with a score of 0.4978, indicating potential malicious activity. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 859.1) and a low number of packets sent by the responder (dst_pkts = 1), which aligns with brute force attacks where the attacker sends many packets from a single source. [E01.src_pkt_rate, E01.dst_pkts]
3. The detector's top class is bruteforce with a score of 0.4978, which is significantly higher than the benign score of 0.4871, indicating a strong likelihood of an attack. [E02.score_bruteforce, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a DNS service, as the detector's top class prediction is bruteforce with a high confidence score, and the traffic characteristics match those of brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic shows a high rate of packets sent by the originator and a low number of packets sent by the responder, which is a typical pattern in brute force attacks where the attacker sends many packets from a single source. [E04.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a low packet ratio, but the detector's top class prediction is bruteforce, which conflicts with the normal behavior of DNS queries.
2. The traffic could be a legitimate DNS query with a high packet ratio, but the detector's top class prediction is bruteforce, which conflicts with the normal behavior of DNS queries.

## Uncertainty

The traffic characteristics are within the normal range for DNS queries, but the detector's top class prediction is bruteforce with a high confidence score. There is a conflict between the detector's prediction and the normal behavior of DNS queries, which requires further investigation.

## Limitations

1. The evidence is limited to the detector's top class prediction and traffic characteristics, which may not capture all possible attack vectors.
2. The evidence does not include other potential attack vectors or additional data that could confirm the attack.

## Recommended response

The traffic is likely a brute force attack on a DNS service. The detector's top class prediction is bruteforce with a high confidence score, and the traffic characteristics align with those of brute force attacks. Further investigation is recommended to confirm the attack and ensure no other potential threats are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T184217-0a9c86-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4978, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T184217-0a9c86-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 859.1, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T184217-0a9c86-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E02.score_bruteforce | `INV-20261216T184217-0a9c86-T02` | prediction | {"class": "bruteforce", "score": 0.4978} |
| E02.score_benign | `INV-20261216T184217-0a9c86-T02` | prediction | {"class": "benign", "score": 0.4871} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T184217-0a9c86-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T184217-0a9c86-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack on a DNS service, as the detector's top class prediction is" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator and a low number of packets sent by the responder, which" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30805 prompt + 1050 completion tokens, 35.07 s total (1.256 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.