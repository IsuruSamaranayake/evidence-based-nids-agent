# Incident report: case C012641

- Investigation ID: `INV-20261213T215956-e117dd` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C012641 has a connection duration of 721.9 seconds, which exceeds the benign 95th percentile (225.4 seconds) by a significant margin (E01.duration). [E01.duration]
2. The flow has 142 source packets, exceeding the benign 95th percentile (132 packets) (E01.src_pkts). [E01.src_pkts]

## Security interpretation

1. The connection state OTH (partial connection) is common in benign traffic (0.028 share) but the long duration and high packet count suggest potential for anomalous behavior (E01.class_profile_conn_state, E04.ZEEK-CONN-STATE-OTH#p1). [E04.ZEEK-CONN-STATE-OTH#p1, E01.class_profile_conn_state, E01.duration, E01.src_pkts]

## Alternative explanations

1. The flow could represent a legitimate long-lived connection (e.g., a one-way data transfer) but the model's low confidence (0.4211) indicates uncertainty (E02.prediction).

## Uncertainty

The model's prediction score (0.4211) is below the 0.6 threshold, and the connection state OTH is not strongly indicative of an attack (E04.ZEEK-CONN-STATE-OTH#p1). The high duration and packet count are outliers but the SHAP contributions for benign are small (E03.shap_conn_state_OTH, E03.shap_bytes_per_src_pkt). The decision is uncertain due to conflicting evidence: the flow's metrics are outside benign ranges but the model still classifies it as benign with low confidence (E02.score_benign).

## Limitations

1. The model's low confidence score (0.4211) indicates weak evidence for the classification (E02.prediction).
2. The connection state OTH is a partial connection, which may be normal but requires context to determine if it's anomalous (E04.ZEEK-CONN-STATE-OTH#p1).

## Recommended response

Further investigation into the source and destination of the flow is recommended to determine if the long duration and high packet count represent a legitimate use case or an attack (E01.duration, E01.src_pkts).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261213T215956-e117dd-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261213T215956-e117dd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261213T215956-e117dd-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.class_profile_conn_state | `INV-20261213T215956-e117dd-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 17967 prompt + 3429 completion tokens, 71.26 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.