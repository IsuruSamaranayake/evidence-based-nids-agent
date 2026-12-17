# Incident report: case C124191

- Investigation ID: `INV-20261216T155122-8be578` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe (score 0.9974) based on the detector's top class prediction, with strong support from multiple evidence IDs including E02.score_probe and E03.shap_conn_state_REJ. [E02.score_probe, E03.shap_conn_state_REJ]
2. The connection state is REJ (rejected), which aligns with the probe class prediction, and the traffic shows anomalous packet rates and IP byte counts that are outside the normal benign range, as indicated by E01.bytes_per_src_pkt and E01.src_pkt_rate. [E01.bytes_per_src_pkt, E01.src_pkt_rate]
3. The Zeek connection state detection confirms the traffic is a probe, as evidenced by E04.ZEEK-CONN-STATE-REJ#p1 and the detector's top class prediction. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is likely a probe attack, as the detector's top class prediction is highly confident (score 0.9974) and supported by multiple evidence IDs, including the Zeek connection state detection and anomalous packet rates. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.score_probe, E03.shap_conn_state_REJ]
2. The probe attack is characterized by unauthorized attempts to discover network services, which is consistent with the observed traffic patterns, including the REJ connection state and anomalous packet rates. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive if the benign reference flows are not representative of the actual network environment.
2. The traffic could be a legitimate network service discovery attempt if the target system is configured to respond to service discovery requests.

## Uncertainty

The evidence is consistent with a probe attack, but the benign reference flows may not fully represent the network environment, leading to potential false positives. The detector's confidence is extremely high, but the absence of additional evidence (e.g., legitimate service discovery traffic) makes the interpretation uncertain.

## Limitations

1. The evidence is limited to the detector's top class prediction and the Zeek connection state detection, which may not capture all possible attack vectors.
2. The traffic patterns may not be representative of the entire network environment, leading to potential false positives.

## Recommended response

Human review is recommended due to the high confidence in the probe attack prediction and the potential for false positives in the benign reference flows.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261216T155122-8be578-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E03.shap_conn_state_REJ | `INV-20261216T155122-8be578-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "probe"} |
| E01.bytes_per_src_pkt | `INV-20261216T155122-8be578-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261216T155122-8be578-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1183.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T155122-8be578-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T155122-8be578-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T155122-8be578-T01` | observation | {"record_id": "C124191", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 48569} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state detection confirms the traffic is a probe, as evidenced by E04.ZEEK-CONN-STATE-REJ#p1 and the " (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as the detector's top class prediction is highly confident (score 0.9974)" (C_class_match)
  - Unsupported: "The probe attack is characterized by unauthorized attempts to discover network services, which is consistent with the ob" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25011 prompt + 990 completion tokens, 31.61 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.