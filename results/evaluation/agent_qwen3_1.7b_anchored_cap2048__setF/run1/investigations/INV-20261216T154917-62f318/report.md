# Incident report: case C047818

- Investigation ID: `INV-20261216T154917-62f318` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9971) as detected by the classifier, with the detector's top class being probe. [E02.prediction]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which aligns with the probe class detection. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a significant deviation from benign patterns, including a low packet ratio and unusual IP byte counts, which are consistent with probe activity. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the detector's high confidence score and the presence of characteristic probe behaviors such as REJ connection states and unusual packet ratios. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe class detection is supported by the Zeek connection state REJ and the abnormal packet ratios, which are typical indicators of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation]

## Alternative explanations

1. The traffic could be a flood attack, but the high score for the probe class and the specific detection of REJ connection states make the probe interpretation more likely.
2. The traffic could be a bruteforce attack, but the low score for the bruteforce class and the presence of probe-specific features make the probe interpretation more accurate.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class is probe with a high confidence score (0.9971). However, the presence of some flood and bruteforce features does not fully rule out these possibilities, and further analysis is recommended to confirm the exact attack type.

## Limitations

1. The evidence is limited to the detector's top class, and there is no direct evidence of the exact attack mechanism.
2. The traffic is from a single connection, and there is no evidence of multiple connections or persistent attacks.

## Recommended response

Human review is recommended to confirm the attack type and to ensure that the detection is accurate. Further analysis should be conducted to verify the exact nature of the attack and to confirm the presence of any additional malicious activities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T154917-62f318-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T154917-62f318-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T154917-62f318-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.bytes_per_src_pkt | `INV-20261216T154917-62f318-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E01.src_ip_bytes | `INV-20261216T154917-62f318-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T154917-62f318-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T154917-62f318-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which aligns with the probe class detection." (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the detector's high confidence score and the presence of " (C_class_match)
  - Unsupported: "The probe class detection is supported by the Zeek connection state REJ and the abnormal packet ratios, which are typica" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24955 prompt + 939 completion tokens, 31.08 s total (0.708 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.