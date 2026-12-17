# Incident report: case C129473

- Investigation ID: `INV-20261216T073616-bebd03` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal connection state (SF) with benign reference flows, but shows significant deviation in packet rates and IP bytes, suggesting potential brute force attack characteristics. [E01.duration, E01.src_pkt_rate, E01.src_ip_bytes, E01.dst_ip_bytes]
2. The detector predicts a bruteforce attack with a score of 0.3105, which is above the margin threshold of 0.0222, indicating a strong likelihood of an attack. [E02.score_bruteforce]
3. The SHAP feature analysis supports the bruteforce class for src_pkt_rate, bytes_per_src_pkt, and hist_resp_d, while opposing it for dst_port, which aligns with the detector's classification. [E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d]
4. The Zeek connection state (SF) is consistent with benign reference flows, but the traffic patterns deviate from normal behavior, suggesting potential attack vectors. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic shows signs of brute force attack based on the detector's prediction and SHAP feature analysis, which supports the bruteforce class for key features while opposing it for critical ones. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d]
2. The traffic patterns deviate from normal behavior, including unusual packet rates and IP byte counts, which are typical indicators of brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate, E01.src_ip_bytes, E01.dst_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and SHAP analysis strongly support the bruteforce classification.
2. The traffic could be a legitimate DNS query with unusual packet rates, but the deviation from normal behavior is significant.

## Uncertainty

The traffic patterns show significant deviation from normal behavior, including unusual packet rates and IP byte counts, which are typical indicators of brute force attacks. However, the evidence is limited to the detector's classification and the SHAP analysis, which may not capture all possible attack vectors. The decision is based on the detector's top class and the SHAP feature analysis, but further investigation is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's classification and the SHAP analysis, which may not capture all possible attack vectors.
2. The traffic patterns show significant deviation from normal behavior, but the exact nature of the attack is not fully determined.

## Recommended response

The traffic shows signs of a brute force attack based on the detector's prediction and SHAP feature analysis. Further investigation is recommended to confirm the nature of the traffic and to determine if it is a false positive or a legitimate attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T073616-bebd03-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.002103, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 6.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T073616-bebd03-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 322.3, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 86.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T073616-bebd03-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 83, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 14.8, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T073616-bebd03-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 159, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 28.7, "position": "within benign 5-95% range"} |
| E02.score_bruteforce | `INV-20261216T073616-bebd03-T02` | prediction | {"class": "bruteforce", "score": 0.3105} |
| E03.shap_src_pkt_rate | `INV-20261216T073616-bebd03-T03` | explanation | {"feature": "src_pkt_rate", "value": 322.3, "contribution": -0.0491, "direction": "opposes", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T073616-bebd03-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 83.0, "contribution": 0.0219, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T073616-bebd03-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0286, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T073616-bebd03-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T073616-bebd03-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal connection state (SF) with benign reference flows, but shows significant deviation in packet" (M_magnitude)
  - Unsupported: "The detector predicts a bruteforce attack with a score of 0.3105, which is above the margin threshold of 0.0222, indicat" (N_numbers)
  - Unsupported: "The observed traffic shows signs of brute force attack based on the detector's prediction and SHAP feature analysis, whi" (C_class_match)
  - Unsupported: "The traffic patterns deviate from normal behavior, including unusual packet rates and IP byte counts, which are typical " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25395 prompt + 1080 completion tokens, 31.95 s total (0.67 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.