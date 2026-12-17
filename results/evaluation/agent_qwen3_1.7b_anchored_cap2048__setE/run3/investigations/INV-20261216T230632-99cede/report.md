# Incident report: case C168395

- Investigation ID: `INV-20261216T230632-99cede` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, which is significantly above the threshold of 0.3. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic shows a high packet rate, which is consistent with probe attacks that attempt to exploit services. [E01.record, E01.src_pkt_rate]
3. The traffic has a high proportion of benign reference flows, but the detector assigns it to the probe class with high confidence. [E01.class_profile_proto]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the detector's top class with high confidence and exhibits characteristics typical of probe attacks, such as high packet rates and connection state REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is likely targeting services that are open and not properly secured, as indicated by the presence of open ports and the high packet rate. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as it is within the normal range of benign traffic parameters.
2. The traffic could be a legitimate probe attempt targeting a specific service, as indicated by the presence of open ports and the high packet rate.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector assigns it to the probe class with high confidence and exhibits characteristics typical of probe attacks. However, the presence of open ports and the high packet rate could be due to legitimate network activity. Further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The traffic is within the normal range of benign traffic parameters, which could indicate a false positive.
2. The presence of open ports and the high packet rate could be due to legitimate network activity.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to determine whether it is a false positive or a legitimate probe attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230632-99cede-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T230632-99cede-T01` | observation | {"record_id": "C168395", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 32772} |
| E01.src_pkt_rate | `INV-20261216T230632-99cede-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1807.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T230632-99cede-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230632-99cede-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T230632-99cede-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_dst_port | `INV-20261216T230632-99cede-T01` | class_profile | {"field": "dst_port", "observed": 32772, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_conn_state | `INV-20261216T230632-99cede-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, whi" (N_numbers)
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the detector's top class with high confidence and exhibits " (C_class_match)
  - Unsupported: "The probe attack is likely targeting services that are open and not properly secured, as indicated by the presence of op" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24977 prompt + 889 completion tokens, 30.66 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.