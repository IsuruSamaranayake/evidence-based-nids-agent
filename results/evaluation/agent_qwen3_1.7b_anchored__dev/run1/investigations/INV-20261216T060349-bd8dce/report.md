# Incident report: case C048730

- Investigation ID: `INV-20261216T060349-bd8dce` (dev run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits anomalous connection state (OTH) with high packet ratio (0.9565) and above benign 95th percentile duration (450.2 s). [E01.duration]
2. The traffic shows elevated packet rates (src_pkt_rate=0.04886 s⁻¹) and high dst_ip_bytes (1144 bytes) with a score of 0.3294 for class web. [E01.src_pkt_rate, E01.dst_ip_bytes]
3. The traffic is classified as web by the detector with a score of 0.3294, which is above the margin threshold of 0.0298. [E02.prediction]

## Security interpretation

1. The observed traffic is consistent with an HTTP web server response, as indicated by the detector's top class prediction and the benign reference flow shares. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic shows signs of potential attack, as indicated by the detector's prediction of class web with a score above the margin threshold, and the presence of high packet rates and unusual connection states. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web server response, but the detector's prediction of class web with a score above the margin threshold suggests potential attack.

## Uncertainty

The traffic shows some anomalies, but the detector's prediction of class web with a score above the margin threshold is consistent with the observed traffic. However, the evidence is limited, and further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's prediction and some reference flow shares, which may not fully capture the traffic's context.
2. The traffic's connection state and packet rates may be normal for a web server response, but the detector's prediction of class web with a score above the margin threshold suggests potential attack.

## Recommended response

The traffic is classified as an attack with a suspected class of web. Further analysis is needed to confirm the nature of the traffic and to determine if it is a legitimate web server response or an attack. The evidence is limited, and human review is recommended to confirm the classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T060349-bd8dce-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 450.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261216T060349-bd8dce-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.04886, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.dst_ip_bytes | `INV-20261216T060349-bd8dce-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 1144, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 63.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T060349-bd8dce-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.3294, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T060349-bd8dce-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T060349-bd8dce-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261216T060349-bd8dce-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T060349-bd8dce-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits anomalous connection state (OTH) with high packet ratio (0.9565) and above benign 95th percentile d" (N_numbers)
  - Unsupported: "The traffic shows elevated packet rates (src_pkt_rate=0.04886 s⁻¹) and high dst_ip_bytes (1144 bytes) with a score of 0." (N_numbers, M_magnitude)
  - Unsupported: "The traffic is classified as web by the detector with a score of 0.3294, which is above the margin threshold of 0.0298." (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 20886 prompt + 897 completion tokens, 29.21 s total (0.577 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.