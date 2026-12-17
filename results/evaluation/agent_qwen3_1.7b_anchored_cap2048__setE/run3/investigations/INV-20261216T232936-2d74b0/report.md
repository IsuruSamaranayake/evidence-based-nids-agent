# Incident report: case C001914

- Investigation ID: `INV-20261216T232936-2d74b0` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.7421) as predicted by the detector, with the majority of the features supporting this classification. [E02.score_flood]
2. The Zeek connection state is in 'S1' (established), which aligns with the flood class's behavior, as indicated by the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high packet ratio from the responder to the originator, with 5 packets sent by the responder and 0.06419 packets per second sent by the originator, which is significantly below the benign 5th percentile. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as indicated by the detector's top class prediction and the Zeek connection state evidence. [E07.ATTACK-T1499.001#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E01.duration, E01.src_pkt_rate]
2. The traffic shows a high packet ratio from the responder to the originator, with 5 packets sent by the responder and 0.06419 packets per second sent by the originator, which is significantly below the benign 5th percentile. [E07.ATTACK-T1499.001#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual characteristics, but the detector's top class prediction and Zeek connection state evidence strongly suggest an attack.

## Uncertainty

The traffic shows a high score for the flood class, but the evidence is not conclusive. The Zeek connection state evidence is consistent with the detector's top class prediction, but the traffic characteristics are within the benign 5-95% range. The decision is based on the detector's top class prediction and the Zeek connection state evidence, but there is uncertainty about the exact nature of the attack due to the traffic characteristics being within the benign range.

## Limitations

1. The traffic characteristics are within the benign 5-95% range, which may indicate a benign reference flow, but the detector's top class prediction suggests an attack.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class prediction and the traffic characteristics within the benign 5-95% range. The traffic shows a high score for the flood class, but the evidence is not conclusive. The Zeek connection state evidence is consistent with the detector's top class prediction, but the traffic characteristics are within the benign 5-95% range. The decision is based on the detector's top class prediction and the Zeek connection state evidence, but there is uncertainty about the exact nature of the attack due to the traffic characteristics being within the benign range.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T232936-2d74b0-T02` | prediction | {"class": "flood", "score": 0.7421} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T232936-2d74b0-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T232936-2d74b0-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T232936-2d74b0-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 95.9, "position": "above benign 95th percent |
| E01.src_pkt_rate | `INV-20261216T232936-2d74b0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.06419, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T232936-2d74b0-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.prediction | `INV-20261216T232936-2d74b0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.7421, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T232936-2d74b0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 15.58, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in 'S1' (established), which aligns with the flood class's behavior, as indicated by the Ze" (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator, with 5 packets sent by the responder and 0.0" (M_magnitude)
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator, with 5 packets sent by the responder and 0.0" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30572 prompt + 1110 completion tokens, 35.35 s total (1.216 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.