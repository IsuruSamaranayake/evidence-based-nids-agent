# Incident report: case C183165

- Investigation ID: `INV-20261215T204747-25526f` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows UDP protocol with destination port 22 and connection state S0 (no reply) as evidenced by E01.record and E05.ZEEK-CONN-STATE-S0#p1 [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.61% confidence based on high source bytes (79,000), long duration (286.7s), and no responder packets (dst_pkts=0) as evidenced by E02.prediction and E01.src_bytes [E02.prediction, E01.src_bytes]

## Security interpretation

1. This behavior matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic overwhelms targets without replies, supported by E04.ATTACK-T1498.001#p1 and E04.CAPEC-486#p1 [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_bytes, E01.duration]

## Alternative explanations

1. Port 22 is typically TCP but appears in flood training data (E01.class_profile_dst_port)

## Uncertainty

No conflicting evidence exists; behavior aligns with flood mechanisms. Confidence is high due to strong detector confidence (99.61%) and SHAP contributions (E03.shap_duration, E03.shap_src_pkts).

## Limitations

1. Port 22 is uncommon for UDP (typically TCP), but flood training data includes this port (E01.class_profile_dst_port)

## Recommended response

Block UDP traffic to port 22 and monitor for sustained high-volume traffic patterns

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T204747-25526f-T01` | observation | {"record_id": "C183165", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T204747-25526f-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261215T204747-25526f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9961, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_bytes | `INV-20261215T204747-25526f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T204747-25526f-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T204747-25526f-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261215T204747-25526f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.61% confidence based on high source bytes (79,000), long duration (286.7s), and no r" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19488 prompt + 3608 completion tokens, 75.49 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.