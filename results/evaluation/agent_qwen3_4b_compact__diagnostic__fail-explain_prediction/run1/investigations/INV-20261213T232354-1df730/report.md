# Incident report: case C198818

- Investigation ID: `INV-20261213T232354-1df730` (diagnostic run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection with a RST packet, which aligns with flood attack patterns where connections are abruptly closed to exhaust resources (E04.ATTACK-T1499.001#p1). [E05.ZEEK-CONN-STATE-RSTO#p1, E04.ATTACK-T1499.001#p1]
2. The detector predicts flood with 98.24% confidence (E02.score_flood) based on the connection state RSTO (0.1493 share in flood training flows) and destination port 443 (0.1805 share in flood training flows) (E01.class_profile_conn_state, E01.class_profile_dst_port). [E02.score_flood, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. The high flood prediction score (98.24%) suggests potential OS exhaustion flooding (E04.ATTACK-T1499.001#p1), but the explain_prediction tool is unavailable (E02.prediction), preventing definitive analysis. [E04.ATTACK-T1499.001#p1, E02.prediction]

## Alternative explanations

1. The low payload bytes (0) and short duration (23.28s) could indicate a benign HTTPS handshake, but the RSTO state and high flood score contradict this.

## Uncertainty

The explain_prediction tool is unavailable (E02.prediction), so the decision cannot be made with confidence.

## Limitations

1. Explain prediction tool unavailable (E02.prediction)

## Recommended response

Monitor traffic from the source IP and investigate further once explain_prediction is available.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261213T232354-1df730-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T232354-1df730-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.score_flood | `INV-20261213T232354-1df730-T02` | prediction | {"class": "flood", "score": 0.9824} |
| E01.class_profile_conn_state | `INV-20261213T232354-1df730-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.class_profile_dst_port | `INV-20261213T232354-1df730-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.prediction | `INV-20261213T232354-1df730-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9824, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

7 LLM calls, 6 tool calls, 27801 prompt + 5150 completion tokens, 106.32 s total (0.095 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.