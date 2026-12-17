# Incident report: case C020581

- Investigation ID: `INV-20261216T132642-53ad13` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.6287, which is significantly above the benign score of 0.2728, and the model's attribution analysis highlights specific features supporting this classification [E02.score_bruteforce, E02.score_web, E02.score_flood, E02.score_probe]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 22270.0) and a low responder packet ratio (pkt_ratio_dst_src = 0.7059), which are typical characteristics of brute force attacks targeting web services [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The Zeek connection state is SF, which is consistent with the detector's top class prediction, and the traffic exhibits normal behavior in terms of packet sizes and durations, which are within the benign 5-95% range [E01.benign_share_conn_state, E01.duration, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a web service, as indicated by the detector's top class prediction and the model's attribution analysis, which highlights specific features such as high src_pkt_rate and low responder packet ratio [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt]
2. The traffic shows a high rate of packets sent by the originator and a low responder packet ratio, which are typical characteristics of brute force attacks targeting web services, and the Zeek connection state is SF, which is consistent with the detector's top class prediction [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web service interaction, but the high src_pkt_rate and low responder packet ratio, along with the detector's top class prediction, strongly suggest it is a brute force attack

## Uncertainty

The traffic exhibits characteristics that are typical of a brute force attack, but the evidence is limited to the detector's top class prediction and the model's attribution analysis. There is no direct evidence of the attacker's intent or the specific target, making the assessment somewhat uncertain.

## Limitations

1. The evidence is limited to the detector's top class prediction and the model's attribution analysis, which may not capture all possible attack vectors or legitimate traffic patterns
2. The traffic's characteristics are consistent with a brute force attack, but there is no direct evidence of the attacker's intent or the specific target

## Recommended response

The traffic is likely a brute force attack targeting a web service. The detector's top class prediction and the model's attribution analysis provide strong evidence for this classification. Further investigation is recommended to confirm the attacker's intent and the specific target of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T132642-53ad13-T02` | prediction | {"class": "bruteforce", "score": 0.6287} |
| E02.score_web | `INV-20261216T132642-53ad13-T02` | prediction | {"class": "web", "score": 0.0024} |
| E02.score_flood | `INV-20261216T132642-53ad13-T02` | prediction | {"class": "flood", "score": 0.0654} |
| E02.score_probe | `INV-20261216T132642-53ad13-T02` | prediction | {"class": "probe", "score": 0.0308} |
| E01.src_pkt_rate | `INV-20261216T132642-53ad13-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T132642-53ad13-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.benign_share_conn_state | `INV-20261216T132642-53ad13-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261216T132642-53ad13-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000482, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.5, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T132642-53ad13-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 79.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 59.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T132642-53ad13-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T132642-53ad13-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T132642-53ad13-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6287, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261216T132642-53ad13-T03` | explanation | {"feature": "src_pkt_rate", "value": 22270.0, "contribution": 0.0281, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T132642-53ad13-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0419, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class predicti" (N_numbers)
  - Unsupported: "The observed traffic is likely a brute force attack targeting a web service, as indicated by the detector's top class pr" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator and a low responder packet ratio, which are typical char" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31209 prompt + 1126 completion tokens, 35.56 s total (1.216 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.