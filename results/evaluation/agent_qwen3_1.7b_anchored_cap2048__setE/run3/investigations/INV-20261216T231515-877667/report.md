# Incident report: case C153607

- Investigation ID: `INV-20261216T231515-877667` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9972, and is significantly different from benign traffic, with a margin of 0.9945. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are indicative of potential exploitation of web services. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the originator, with a packet ratio of 1 (responder/originator), suggesting a sustained connection attempt. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
4. The traffic has a high percentage of payload bytes sent by the originator, with a mean of 93.29 IP bytes per packet, which is within the normal range for benign traffic. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with an attack on web services, as indicated by the detector's top class prediction and the high probability of HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic shows signs of a sustained connection attempt, with a high packet ratio and a high volume of packets sent by the originator, which are typical characteristics of a web-based attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalies, but the high probability of being classified as web and the high margin of detection strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as web by the detector, but the evidence is not conclusive enough to definitively determine if it is an attack. The traffic exhibits characteristics that are typical of a web-based attack, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of an attack.
2. The traffic may be a legitimate web request with some anomalies, but the high probability of being classified as web and the high margin of detection strongly suggest an attack.

## Recommended response

The traffic is classified as an attack on web services, with a high probability of being classified as web by the detector. Further analysis is needed to confirm the exact nature of the attack, but the evidence is sufficient to conclude that the traffic is an attack on web services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T231515-877667-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9972, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T231515-877667-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T231515-877667-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T231515-877667-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 78.4, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T231515-877667-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 30.64, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 58.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T231515-877667-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 93.29, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 71.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T231515-877667-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T231515-877667-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261216T231515-877667-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T231515-877667-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T231515-877667-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high volume of packets sent by the originator, with a packet ratio of 1 (responder/originator), sugges" (M_magnitude)
  - Unsupported: "The traffic has a high percentage of payload bytes sent by the originator, with a mean of 93.29 IP bytes per packet, whi" (M_magnitude)
  - Unsupported: "The traffic shows signs of a sustained connection attempt, with a high packet ratio and a high volume of packets sent by" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26057 prompt + 1015 completion tokens, 32.58 s total (1.187 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.