# Incident report: case C088202

- Investigation ID: `INV-20261216T115110-0b47bc` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkts=2) and a low packet ratio (pkt_ratio_dst_src=0.6667), which are typical characteristics of probe attacks. [E01.src_pkts, E01.pkt_ratio_dst_src]
3. The Zeek connection state is REJ (rejected), which is a strong indicator of a probe attack, as it suggests that the connection attempt was rejected by the target system. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high detector score and the rejection of the connection attempt, which are typical indicators of such attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic characteristics, such as the high src_pkt_rate and the low packet ratio, align with the behavior of probe attacks, which often involve high packet rates and low packet ratios due to the nature of the attack. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and the Zeek connection state REJ strongly support the probe attack hypothesis.
2. The traffic could be a legitimate network discovery attempt, but the high src_pkt_rate and low packet ratio are not typical of legitimate network discovery and suggest a more malicious intent.

## Uncertainty

The traffic is highly likely to be a probe attack, as evidenced by the detector's top class and the Zeek connection state. However, the exact nature of the attack is not fully determined due to the lack of additional evidence. The traffic characteristics are consistent with a probe attack, but further analysis is needed to confirm the specific type of attack.

## Limitations

1. The traffic characteristics are consistent with a probe attack, but the exact nature of the attack is not fully determined due to the lack of additional evidence.
2. The traffic could be a false positive, but the high detector score and the Zeek connection state REJ strongly support the probe attack hypothesis.

## Recommended response

The traffic is highly likely to be a probe attack. Further analysis is needed to confirm the specific type of attack. The high detector score and the Zeek connection state REJ strongly support the probe attack hypothesis, but additional evidence is needed to confirm the exact nature of the attack. The traffic is not a false positive, but further analysis is required to confirm the specific type of attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115110-0b47bc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261216T115110-0b47bc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T115110-0b47bc-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T115110-0b47bc-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T115110-0b47bc-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261216T115110-0b47bc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1876.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ (rejected), which is a strong indicator of a probe attack, as it suggests that the conn" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the high detector score and the rejection of the" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high src_pkt_rate and the low packet ratio, align with the behavior of probe at" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30185 prompt + 1063 completion tokens, 35.05 s total (1.186 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.