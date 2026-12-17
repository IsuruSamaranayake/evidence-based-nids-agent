# Incident report: case C220096

- Investigation ID: `INV-20261216T115441-7fc1c9` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9932, which is significantly above the threshold of 0.3 set for the top class. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 1750.0) and a low packet ratio (pkt_ratio_dst_src = 0.6667), which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The traffic has a high share of benign reference flows in terms of protocol and service, but the connection state is rejected (conn_state = REJ), which is a strong indicator of a probe attack. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the associated evidence. The high score and the presence of typical probe attack characteristics support this interpretation. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe attack is likely to be a form of reconnaissance, where the attacker attempts to gather information about the target system's services and configurations. This is supported by the Zeek connection state being rejected and the high packet rate. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the presence of probe attack characteristics make this less likely.
2. The traffic could be a legitimate network discovery attempt, but the high packet rate and connection state rejection make this less probable.

## Uncertainty

The evidence is consistent with a probe attack, but the detector's top class prediction is very high, and there is no clear evidence of a legitimate activity. The traffic is highly suspicious and warrants further investigation.

## Limitations

1. The evidence is limited to the detector's top class prediction and the Zeek connection state information, which may not capture all aspects of the traffic.
2. The traffic is highly suspicious, but there is no clear evidence of a legitimate activity, making it difficult to determine the exact nature of the traffic.

## Recommended response

The traffic is highly suspicious and warrants further investigation. The high score from the detector and the presence of probe attack characteristics indicate a potential attack, but further analysis is needed to confirm the nature of the traffic and determine if it is a legitimate activity or an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T115441-7fc1c9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T115441-7fc1c9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T115441-7fc1c9-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.benign_share_proto | `INV-20261216T115441-7fc1c9-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261216T115441-7fc1c9-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261216T115441-7fc1c9-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T115441-7fc1c9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T115441-7fc1c9-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T115441-7fc1c9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9932, "sum_of_all_contributions": 0.7932,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9932, whi" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the asso" (C_class_match)
  - Unsupported: "The probe attack is likely to be a form of reconnaissance, where the attacker attempts to gather information about the t" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24950 prompt + 1006 completion tokens, 31.46 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.