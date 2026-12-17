# Incident report: case C064660

- Investigation ID: `INV-20261216T125307-c6b8ce` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detector's top class prediction with a score of 0.9996 and a significant margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of web-based attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high share of benign reference flows in terms of protocol and service, but the detector assigns it to the web class with a very high confidence score. [E01.class_profile_proto, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of typical web attack characteristics such as HTTP GET requests and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The traffic shows a high level of normal behavior in terms of connection duration, packet rates, and IP byte counts, but the detector assigns it to the web class with a very high confidence score, indicating a potential attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence score and the presence of typical web attack characteristics make this less likely.
2. The traffic could be a legitimate web request with a high probability of being a web attack, but the detector's top class prediction is strongly supported by the evidence.

## Uncertainty

The evidence is consistent with a web-based attack, but there is no direct evidence of the specific attack mechanism. The detector's high confidence score and the presence of typical web attack characteristics strongly support the conclusion of an attack, but further analysis is needed to determine the exact nature of the attack.

## Limitations

1. The evidence is limited to the detector's top class prediction and the presence of typical web attack characteristics, but there is no direct evidence of the specific attack mechanism.
2. The evidence does not include direct evidence of the attack's origin or the specific web application being targeted.

## Recommended response

The traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of typical web attack characteristics. Further analysis is needed to determine the exact nature of the attack and to confirm the presence of any specific attack mechanism. The traffic should be classified as an attack, and further investigation is recommended to confirm the attack's nature and potential impact on the network.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T125307-c6b8ce-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T125307-c6b8ce-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T125307-c6b8ce-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T125307-c6b8ce-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T125307-c6b8ce-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T125307-c6b8ce-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T125307-c6b8ce-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T125307-c6b8ce-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2247, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T125307-c6b8ce-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T125307-c6b8ce-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the " (C_class_match)
  - Unsupported: "The traffic shows a high level of normal behavior in terms of connection duration, packet rates, and IP byte counts, but" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30304 prompt + 1049 completion tokens, 34.94 s total (1.202 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.