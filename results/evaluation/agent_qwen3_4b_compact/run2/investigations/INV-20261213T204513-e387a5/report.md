# Incident report: case C012641

- Investigation ID: `INV-20261213T204513-e387a5` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state OTH (E04.ZEEK-CONN-STATE-OTH#p1) indicates a partial connection without SYN, which is a legitimate scenario but observed with an unusually long duration of 721.9 seconds (E01.duration) exceeding the benign 95th percentile by a factor of 2600x. [E04.ZEEK-CONN-STATE-OTH#p1, E01.duration]
2. The originator packet count (142 packets) (E01.src_pkts) exceeds the benign 95th percentile (132 packets) by 10 packets, indicating potential anomalous traffic volume. [E01.src_pkts]

## Security interpretation

1. The connection state OTH (E04.ZEEK-CONN-STATE-OTH#p1) is a known benign scenario for partial connections, but the long duration (E01.duration) and high packet count (E01.src_pkts) suggest possible resource exhaustion or a legitimate long-lived connection, with the model's SHAP contributions (E03.shp [E04.ZEEK-CONN-STATE-OTH#p1, E01.duration, E01.src_pkts]

## Alternative explanations

1. The long duration could be a legitimate one-way connection (e.g., a file transfer) or a misconfigured service, but the high packet count suggests potential resource exhaustion.

## Uncertainty

The model's prediction (0.4211) is below the 0.6 threshold, and the margin between benign (0.4211) and bruteforce (0.3571) is small (0.063), but the connection state OTH (E04.ZEEK-CONN-STATE-OTH#p1) is a known benign scenario. The duration (E01.duration) is outside the benign range, creating conflicting evidence that requires further investigation to determine if the traffic is benign or an attack (e.g., bruteforce).

## Limitations

1. The model's prediction score is below 0.6, and the behavior (long duration) is outside the benign range, but the connection state OTH is a known benign scenario.

## Recommended response

Further investigation into the source and destination IP addresses, application layer protocols, and potential legitimate use cases for long-lived connections is recommended.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261213T204513-e387a5-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.duration | `INV-20261213T204513-e387a5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261213T204513-e387a5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 3 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state OTH (E04.ZEEK-CONN-STATE-OTH#p1) indicates a partial connection without SYN, which is a legitimate " (N_numbers)
  - Unsupported: "The originator packet count (142 packets) (E01.src_pkts) exceeds the benign 95th percentile (132 packets) by 10 packets," (N_numbers)
  - Unsupported: "The connection state OTH (E04.ZEEK-CONN-STATE-OTH#p1) is a known benign scenario for partial connections, but the long d" (C_class_match)

## Resource use

5 LLM calls, 4 tool calls, 18413 prompt + 3705 completion tokens, 76.56 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.