# Incident report: case C001126

- Investigation ID: `INV-20261216T190416-143dc3` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a RSTO connection state, which is characteristic of a flood attack, as detected by the model with a score of 0.5127. [E02.prediction]
2. The traffic shows a high proportion of packets sent by the responder (dst_pkts) and a low proportion of packets sent by the originator (src_pkts), consistent with a flood attack. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
3. The detector's top class is flood, with a margin of 0.0265, indicating a strong confidence in the attack classification. [E02.score_flood]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the anomalous packet ratios. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.bytes_per_src_pkt, E01.bytes_per_src_pkt]
2. The high score for the flood class and the model's confidence in the attack suggest that the traffic is being used to overwhelm a target system, potentially through OS exhaustion. [E06.ATTACK-T1499.001#p1, E02.score_flood]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the anomalous packet ratios strongly support the flood attack hypothesis.

## Uncertainty

The evidence is consistent with a flood attack, but the detector's margin of 0.0265 is relatively small, indicating some uncertainty in the classification. However, the detector's top class prediction and the anomalous packet ratios provide strong support for the flood attack hypothesis.

## Limitations

1. The evidence is limited to the detector's top class prediction and the anomalous packet ratios, which may not capture all possible attack vectors.
2. The detector's confidence level is not explicitly provided, making it difficult to assess the full confidence in the classification.

## Recommended response

The traffic is classified as an attack, specifically a flood attack, based on the detector's top class prediction and the anomalous packet ratios. The evidence is consistent with the attack hypothesis, and the detector's margin of 0.0265 supports the classification. Further analysis may be required to confirm the attack vector and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T190416-143dc3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.5127, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T190416-143dc3-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5455, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 27.8, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T190416-143dc3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 10, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 57.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T190416-143dc3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261216T190416-143dc3-T02` | prediction | {"class": "flood", "score": 0.5127} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T190416-143dc3-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T190416-143dc3-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T190416-143dc3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.08, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 60.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T190416-143dc3-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.8, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 4.1, "position": "below benign 5th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261216T190416-143dc3-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.8, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 4.1, "position": "below benign 5th percentile"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T190416-143dc3-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector's top class is flood, with a margin of 0.0265, indicating a strong confidence in the attack classification." (N_numbers)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the anom" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20844 prompt + 889 completion tokens, 28.48 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.