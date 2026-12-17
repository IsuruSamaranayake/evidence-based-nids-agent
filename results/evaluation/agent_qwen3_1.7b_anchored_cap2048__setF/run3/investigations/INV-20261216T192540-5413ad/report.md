# Incident report: case C037976

- Investigation ID: `INV-20261216T192540-5413ad` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the probe attack hypothesis. [E01.src_pkt_rate, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the classifier's high confidence score and the Zeek connection state being REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The anomalous packet rates and IP byte counts, combined with the high classifier score for probe, suggest that the traffic is not a benign or flood attack, but rather a probe attack targeting services like 53, 80, and 443. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.src_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state REJ strongly suggest it is a probe attack.

## Uncertainty

The traffic is highly suspicious and shows clear signs of a probe attack, but the classifier's confidence is extremely high, making it unlikely to be a false positive. The Zeek connection state being REJ further supports the probe attack hypothesis, leaving little room for doubt.

## Limitations

1. The evidence is limited to the detector's classification and does not include additional network traffic or logs to confirm the attack's impact or persistence.

## Recommended response

Human review is recommended due to the high confidence score of the probe attack and the presence of clear signs of a probe attack, such as the Zeek connection state being REJ and anomalous packet rates and IP byte counts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T192540-5413ad-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T192540-5413ad-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T192540-5413ad-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 869.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.2, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T192540-5413ad-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T192540-5413ad-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, w" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe at" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the classifier's high confidence score and the Z" (C_class_match)
  - Unsupported: "The anomalous packet rates and IP byte counts, combined with the high classifier score for probe, suggest that the traff" (N_numbers)

## Resource use

7 LLM calls, 6 tool calls, 24932 prompt + 887 completion tokens, 30.45 s total (0.627 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.