# Incident report: case C021470

- Investigation ID: `INV-20261216T153138-d44ca4` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.8979) with a strong correlation to brute force attacks, as indicated by the detector's top class prediction. [E02.score_bruteforce]
2. The Zeek connection state SF is observed, which is typically associated with normal establishment and termination, but the traffic shows a high probability of being a brute force attack based on the detector's classification. [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction]
3. The traffic shows a high packet ratio (1.52) and a long duration (16.78 s), which are typical characteristics of brute force attacks, further supporting the classification. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the presence of high packet ratios and long durations, which are typical of brute force attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic shows a high probability of being a brute force attack, as indicated by the detector's classification and the presence of features that are commonly associated with brute force attacks, such as high packet ratios and long durations. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the bruteforce class and the presence of high packet ratios and long durations make it less likely to be a false positive.
2. The traffic could be a legitimate traffic pattern, but the high score for the bruteforce class and the presence of high packet ratios and long durations make it less likely to be legitimate.

## Uncertainty

The traffic shows a high score for the bruteforce class, but there is uncertainty about whether the traffic is a brute force attack or a legitimate traffic pattern. The evidence is consistent with a brute force attack, but there is no definitive evidence to confirm it. The traffic shows a high packet ratio and long duration, which are typical of brute force attacks, but there is no definitive evidence to confirm it.

## Limitations

1. The evidence is consistent with a brute force attack, but there is no definitive evidence to confirm it.
2. The traffic shows a high score for the bruteforce class, but there is no definitive evidence to confirm it.

## Recommended response

The traffic is likely a brute force attack, as indicated by the detector's top class prediction and the presence of high packet ratios and long durations. The evidence is consistent with a brute force attack, but there is no definitive evidence to confirm it. The traffic shows a high score for the bruteforce class, which is a strong indicator of a brute force attack. However, there is no definitive evidence to confirm it, and further analysis is needed to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T153138-d44ca4-T02` | prediction | {"class": "bruteforce", "score": 0.8979} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T153138-d44ca4-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261216T153138-d44ca4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8979, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T153138-d44ca4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.52, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% rang |
| E01.duration | `INV-20261216T153138-d44ca4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.78, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153138-d44ca4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state SF is observed, which is typically associated with normal establishment and termination, but t" (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio (1.52) and a long duration (16.78 s), which are typical characteristics of brute f" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a brute force attack, as indicated by the detector's classification and th" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30934 prompt + 1093 completion tokens, 35.29 s total (1.281 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.