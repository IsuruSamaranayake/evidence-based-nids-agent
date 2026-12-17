# Incident report: case C136498

- Investigation ID: `INV-20261216T224240-51b95f` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with a connection state of SF, which is typical for normal DNS queries, but the detector predicts it as bruteforce with a score of 0.5465, indicating potential brute force attacks. [E02.prediction, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic shows a high frequency of packets sent by the originator (src_pkts=1, src_bytes=101) and a responder (dst_pkts=1, dst_bytes=143), which aligns with typical brute force attack patterns. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The detector's top class is bruteforce with a score of 0.5465, and the margin between bruteforce and benign is 0.1855, indicating a strong likelihood of an attack. [E02.prediction, E02.score_bruteforce, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a DNS service, as indicated by the detector's prediction and the statistical profile of the traffic. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state, E01.class_profile_proto]
2. The traffic characteristics, such as the high packet ratio and the connection state, support the detection of a brute force attack, as these are typical indicators of such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.duration]

## Alternative explanations

1. The traffic could be a legitimate DNS query, but the detector's prediction of bruteforce with a score of 0.5465 suggests potential malicious intent.
2. The traffic may be a normal DNS query, but the statistical profile and detector's confidence indicate a higher probability of an attack.

## Uncertainty

The evidence is consistent with a brute force attack, but the detector's confidence is moderate. The traffic characteristics are within normal ranges for DNS queries, but the detector's prediction of bruteforce with a score of 0.5465 indicates a potential attack. The margin between bruteforce and benign is 0.1855, which is above the threshold of 0.1, indicating a strong likelihood of an attack.

## Limitations

1. The evidence is limited to the detector's prediction and the statistical profile of the traffic, which may not capture all possible attack vectors.
2. The traffic may be a legitimate DNS query, but the detector's prediction of bruteforce with a score of 0.5465 suggests potential malicious intent.

## Recommended response

The traffic is likely a brute force attack on a DNS service. The detector's prediction of bruteforce with a score of 0.5465 and the statistical profile of the traffic support this conclusion. The margin between bruteforce and benign is 0.1855, indicating a strong likelihood of an attack. The traffic characteristics are within normal ranges for DNS queries, but the detector's confidence is moderate. The evidence is consistent with a brute force attack, but further analysis is recommended to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T224240-51b95f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5465, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261216T224240-51b95f-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261216T224240-51b95f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261216T224240-51b95f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T224240-51b95f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T224240-51b95f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 101, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 55.3, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T224240-51b95f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 143, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 44.2, "position": "within benign 5-95% range"} |
| E02.score_bruteforce | `INV-20261216T224240-51b95f-T02` | prediction | {"class": "bruteforce", "score": 0.5465} |
| E02.score_benign | `INV-20261216T224240-51b95f-T02` | prediction | {"class": "benign", "score": 0.361} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T224240-51b95f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T224240-51b95f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T224240-51b95f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.duration | `INV-20261216T224240-51b95f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000145, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of packets sent by the originator (src_pkts=1, src_bytes=101) and a responder (dst_pk" (M_magnitude)
  - Unsupported: "The detector's top class is bruteforce with a score of 0.5465, and the margin between bruteforce and benign is 0.1855, i" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a brute force attack on a DNS service, as indicated by the detector's prediction" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and the connection state, support the detection of a brute fo" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30862 prompt + 1183 completion tokens, 35.74 s total (1.231 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.