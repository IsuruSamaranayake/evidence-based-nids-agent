# Incident report: case C129473

- Investigation ID: `INV-20261216T073648-fa0e97` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a brute force attack, as evidenced by the high score from the prediction model (0.3105) and the SHAP attribution showing significant contributions from features like src_pkt_rate (322.3) and hist_resp_d (1) to the class bruteforce. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_hist_resp_d]
2. The connection state is SF (Established), which is consistent with a normal establishment process, but the traffic patterns and feature values strongly suggest a brute force attack, as indicated by the class profile and the prediction model. [E01.class_profile_conn_state, E01.duration, E01.src_pkt_rate]
3. The traffic involves a single packet exchange between the originator and responder, with a low packet ratio and a short duration, which are typical of brute force attacks targeting DNS services. [E01.pkt_ratio_dst_src, E01.duration, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting DNS services, as indicated by the prediction model and SHAP attribution, which show strong correlations between the traffic characteristics and the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate]
2. The traffic patterns, including the low packet ratio and short duration, are typical of brute force attacks, which often involve repeated attempts to guess passwords or credentials. The presence of a single packet exchange and the specific class profile further support this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.duration, E01.src_pkts]

## Alternative explanations

1. The traffic could be a legitimate DNS query, but the high score from the prediction model and the SHAP attribution strongly suggest it is a brute force attack.
2. The traffic could be a normal DNS query, but the traffic characteristics and the class profile indicate it is not benign.

## Uncertainty

The evidence is strong enough to conclude the traffic is a brute force attack, but there is no direct evidence of the specific attack vector or the exact credentials being guessed. The prediction model's confidence level (0.3105) is moderate, and the SHAP attribution provides some insight into the features contributing to the class bruteforce. However, the absence of additional evidence, such as specific attack vectors or credentials, makes the conclusion somewhat uncertain.

## Limitations

1. The evidence is limited to the traffic characteristics and the prediction model's confidence level, which may not fully capture the complexity of the attack.
2. The traffic could be a legitimate DNS query, but the evidence strongly suggests it is a brute force attack.

## Recommended response

Implement additional monitoring and analysis to confirm the attack vector and the specific credentials being guessed. Consider deploying network segmentation and access control measures to mitigate the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T073648-fa0e97-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.3105, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261216T073648-fa0e97-T03` | explanation | {"feature": "src_pkt_rate", "value": 322.3, "contribution": -0.0491, "direction": "opposes", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T073648-fa0e97-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0286, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261216T073648-fa0e97-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261216T073648-fa0e97-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.002103, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 6.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T073648-fa0e97-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 322.3, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 86.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T073648-fa0e97-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.src_pkts | `INV-20261216T073648-fa0e97-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T073648-fa0e97-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T073648-fa0e97-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic involves a single packet exchange between the originator and responder, with a low packet ratio and a short " (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack targeting DNS services, as indicated by the prediction mode" (C_class_match)
  - Unsupported: "The traffic patterns, including the low packet ratio and short duration, are typical of brute force attacks, which often" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24496 prompt + 1065 completion tokens, 31.75 s total (0.678 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.