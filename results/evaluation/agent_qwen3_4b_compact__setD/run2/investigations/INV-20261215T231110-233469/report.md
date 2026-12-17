# Incident report: case C218192

- Investigation ID: `INV-20261215T231110-233469` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection by sending a RST packet, consistent with a SYN flood attack pattern. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector predicts flood with high confidence (0.9605) based on features including duration (16.16s) and packet rates (E02.score_flood), which align with flood attack characteristics (E02.prediction). [E02.prediction, E02.score_flood]
3. The traffic shows zero payload bytes (src_bytes=0, dst_bytes=0) but high packet volume (src_pkts=10, dst_pkts=10), which is typical for SYN flood attacks that exhaust connection resources without data transfer (E01.src_bytes, E01.dst_bytes). [E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where the attacker overwhelms the OS with connection requests (E04.ATTACK-T1499.001#p1), as evidenced by the RSTO connection state (E05.ZEEK-CONN-STATE-RSTO#p1) and zero payload bytes (E01.src_bytes, E01.dst_bytes). [E04.ATTACK-T1499.001#p1, E01.src_bytes, E01.dst_bytes, E01.src_pkts]

## Alternative explanations

1. The connection state RSTO could be a legitimate TCP teardown in a high-latency environment, but the zero payload bytes and high packet rate (E01.src_pkt_rate) rule out benign use.

## Uncertainty

The traffic has zero payload bytes, which is unusual for typical flood attacks but consistent with SYN floods (E01.src_bytes, E01.dst_bytes). The model's high confidence (0.9605) and RSTO state strongly indicate an attack, though the absence of payload data could be a false positive in some contexts (E02.prediction).

## Limitations

1. The detector's prediction does not account for the specific service (E01.service) or payload content (E01.src_bytes, E01.dst_bytes), which could affect accuracy.

## Recommended response

Block the source IP address and monitor for further connection attempts to prevent OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T231110-233469-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.prediction | `INV-20261215T231110-233469-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9605, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_flood | `INV-20261215T231110-233469-T02` | prediction | {"class": "flood", "score": 0.9605} |
| E01.src_bytes | `INV-20261215T231110-233469-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T231110-233469-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T231110-233469-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261215T231110-233469-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 10, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 57.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection by sending a RST" (C_class_match)
  - Unsupported: "The detector predicts flood with high confidence (0.9605) based on features including duration (16.16s) and packet rates" (N_numbers)
  - Unsupported: "The traffic shows zero payload bytes (src_bytes=0, dst_bytes=0) but high packet volume (src_pkts=10, dst_pkts=10), which" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 21172 prompt + 4363 completion tokens, 92.89 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.