# Incident report: case C012641

- Investigation ID: `INV-20261213T231332-645e20` (diagnostic run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state OTH (Zeek Conn::Info: No SYN seen, just midstream traffic) is observed in flow C012641 with a duration of 721.9 seconds, significantly above the benign median of 0.2791 seconds and the 95th percentile of 225.4 seconds (E04.ZEEK-CONN-STATE-OTH#p1, E01.duration). [E04.ZEEK-CONN-STATE-OTH#p1, E01.duration]
2. The protocol 'unknown_transport' occurs in 0.17% of benign reference flows but is also present in 0.16% of bruteforce flows (E01.class_profile_proto). [E01.class_profile_proto]

## Security interpretation

1. The partial connection state OTH may indicate a legitimate long-running service (e.g., a persistent connection) rather than an attack, as supported by the Zeek documentation (E04.ZEEK-CONN-STATE-OTH#p1). [E04.ZEEK-CONN-STATE-OTH#p1]

## Alternative explanations

1. The flow could represent a legitimate service with a long-lived connection that has not yet been terminated (e.g., a database connection), but the low detector confidence score (0.4211) suggests uncertainty.

## Uncertainty

The connection state OTH is consistent with benign behavior (partial connections), but the high duration and protocol 'unknown_transport' create ambiguity. The detector's low confidence (score <0.6) and unavailable explain_prediction tool prevent definitive classification. The evidence is insufficient for a clear decision due to conflicting indicators (E02.prediction, E01.duration).

## Limitations

1. The explain_prediction tool is unavailable (diagnostic run: tool disabled by configuration), preventing deeper analysis of the prediction (E02.prediction).

## Recommended response

Further investigation into the service type and connection purpose is required to determine if the flow is benign or an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261213T231332-645e20-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.duration | `INV-20261213T231332-645e20-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261213T231332-645e20-T01` | class_profile | {"field": "proto", "observed": "unknown_transport", "share_of_training_flows_by_class": {"benign": 0.0017, "bruteforce": 0.0016, "flood": 0.0003, "probe": 0.0001, "web": 0.0002}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 4/4
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

5 LLM calls, 5 tool calls, 18301 prompt + 3875 completion tokens, 79.32 s total (0.021 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.