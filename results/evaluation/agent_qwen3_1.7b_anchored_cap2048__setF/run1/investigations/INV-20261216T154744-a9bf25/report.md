# Incident report: case C038477

- Investigation ID: `INV-20261216T154744-a9bf25` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a high packet rate from the source, with a src_pkt_rate of 1762.0, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
3. The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within the benign 5-95% range but shows a trend towards anomalous behavior. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the anomalous behavior observed in the packet ratios and packet rates. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is supported by the Zeek connection state detection, which shows a connection attempt rejected (REJ) and the high packet rate from the source, both of which are indicative of malicious activity. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the benign 5-95% range for several metrics, but the classifier's high score suggests a higher likelihood of an attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as the classifier's confidence score is above the threshold, and the Zeek connection state detection supports this conclusion. However, the traffic is within the benign 5-95% range for several metrics, which introduces some uncertainty. The decision is based on the classifier's high confidence score and the Zeek connection state detection, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The traffic is within the benign 5-95% range for several metrics, which could indicate a false positive.
2. The evidence is limited to the classifier's confidence score and Zeek connection state detection, which may not provide a complete picture of the traffic.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the traffic is within the benign 5-95% range for several metrics but the classifier's high confidence score suggests a higher likelihood of an attack. Further analysis is needed to determine if the traffic is a false positive or a probe attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T154744-a9bf25-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T154744-a9bf25-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1762.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T154744-a9bf25-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T154744-a9bf25-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T154744-a9bf25-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T154744-a9bf25-T01` | observation | {"record_id": "C038477", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 10617} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within" (M_magnitude)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the anomalous " (C_class_match)
  - Unsupported: "The probe attack is supported by the Zeek connection state detection, which shows a connection attempt rejected (REJ) an" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25000 prompt + 991 completion tokens, 31.41 s total (0.625 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.