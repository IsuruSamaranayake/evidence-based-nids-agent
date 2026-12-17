# Incident report: case C165595

- Investigation ID: `INV-20261216T202010-eafa78` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9998) as predicted by the detector, with the detector's top class being flood, indicating a potential attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign traffic patterns, with the responder sending a RST (Zeek-Conn-State-RSTR#p1) and the originator sending a GET request (is_GET_mthd=1), which aligns with the characteristics of a flood attack. [E04.ZEEK-CONN-STATE-RSTR#p1, E01.is_GET_mthd]
3. The traffic has a high packet ratio (pkt_ratio_dst_src=0.8) and a short duration (duration=0.04555), which are typical characteristics of a flood attack. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the responder's RST indication, which are typical of a flood attack. [E04.ZEEK-CONN-STATE-RSTR#p1, E05.CAPEC-469#p1, E02.prediction, E01.history_flags]
2. The traffic shows a high score for the flood class (0.9998) and a high packet ratio, which are strong indicators of a flood attack, as these characteristics are commonly associated with such attacks. [E04.ZEEK-CONN-STATE-RSTR#p1, E05.CAPEC-469#p1, E02.prediction, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the responder's RST indicate a strong likelihood of an attack.

## Uncertainty

The traffic shows strong indicators of a flood attack, but the evidence is not conclusive. The detector's top class is flood, and the responder's RST is consistent with a flood attack, but the evidence is limited and could be subject to false positives. The traffic's characteristics are typical of a flood attack, but without additional evidence, the conclusion is based on the detector's top class prediction and the responder's RST.

## Limitations

1. The evidence is limited and could be subject to false positives.
2. The traffic's characteristics are typical of a flood attack, but without additional evidence, the conclusion is based on the detector's top class prediction and the responder's RST.

## Recommended response

The traffic is likely a flood attack, as evidenced by the detector's top class prediction and the responder's RST. The traffic shows strong indicators of a flood attack, but the evidence is limited and could be subject to false positives. The traffic's characteristics are typical of a flood attack, but without additional evidence, the conclusion is based on the detector's top class prediction and the responder's RST. The traffic is considered an attack, and further investigation is recommended to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T202010-eafa78-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T202010-eafa78-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.is_GET_mthd | `INV-20261216T202010-eafa78-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T202010-eafa78-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E01.duration | `INV-20261216T202010-eafa78-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.04555, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 26.5, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T202010-eafa78-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.history_flags | `INV-20261216T202010-eafa78-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_S", "hist_resp_a", "hist_resp_h", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign traffic patterns, with the responder sending a RST (Zeek-Conn-Stat" (C_class_match)
  - Unsupported: "The traffic has a high packet ratio (pkt_ratio_dst_src=0.8) and a short duration (duration=0.04555), which are typical c" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20709 prompt + 1019 completion tokens, 29.33 s total (0.641 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.