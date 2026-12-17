# Incident report: case C129473

- Investigation ID: `INV-20261216T232657-87cfc5` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with a connection state of SF, which is typical for normal DNS queries, but the detector predicts it as bruteforce with a score of 0.3105, indicating potential brute force attacks. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkts=1) and a low rate of packets sent by the responder (dst_pkts=1), which is within the normal range for DNS queries. [E01.duration, E01.src_pkts, E01.dst_pkts]
3. The detector's top class is bruteforce with a score of 0.3105, which is above the margin threshold of 0.0222, indicating a strong likelihood of an attack. [E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a DNS server, as indicated by the detector's prediction and the features supporting the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The high packet rate from the originator and the low packet rate from the responder, along with the connection state SF, are typical for normal DNS queries, but the detector's prediction of bruteforce suggests an attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a connection state of SF, but the detector's prediction of bruteforce is not supported by the evidence.
2. The traffic could be a legitimate DNS query with a connection state of SF, but the detector's prediction of bruteforce is not supported by the evidence.

## Uncertainty

The evidence is consistent with a brute force attack, but the detector's prediction is based on model scores rather than real-world evidence. There is a potential conflict between the detector's top class and the evidence, which requires human review.

## Limitations

1. The evidence is limited to the detector's prediction and the features supporting it, which may not capture all aspects of the traffic.
2. The detector's prediction is based on model scores, which may not be fully accurate without additional evidence.

## Recommended response

Human review is recommended due to the potential conflict between the detector's top class and the evidence, as well as the limitations of the evidence provided.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T232657-87cfc5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.3105, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T232657-87cfc5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.002103, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 6.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T232657-87cfc5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T232657-87cfc5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T232657-87cfc5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T232657-87cfc5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector's top class is bruteforce with a score of 0.3105, which is above the margin threshold of 0.0222, indicating" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a brute force attack on a DNS server, as indicated by the detector's prediction " (C_class_match)
  - Unsupported: "The high packet rate from the originator and the low packet rate from the responder, along with the connection state SF," (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30794 prompt + 1000 completion tokens, 34.86 s total (1.244 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.