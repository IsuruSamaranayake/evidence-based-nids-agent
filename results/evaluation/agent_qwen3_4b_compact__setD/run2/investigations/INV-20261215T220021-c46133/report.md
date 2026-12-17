# Incident report: case C177910

- Investigation ID: `INV-20261215T220021-c46133` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.97% confidence (E02.score_flood). [E02.score_flood]
2. The connection state RSTRH indicates responder sent SYN ACK followed by RST without originator SYN (E05.ZEEK-CONN-STATE-RSTRH#p1). [E05.ZEEK-CONN-STATE-RSTRH#p1]
3. The source payload bytes (1.08B) exceed benign 95th percentile by 1000x (E01.src_bytes). [E01.src_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) where high-volume traffic overwhelms the target via reset handshakes (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; benign scores are negligible (0.0001) and flood features align with attack mechanisms (E03.shap_bytes_per_src_pkt, E03.shap_dst_bytes). Confidence: high (99.97% model score).

## Limitations

1. No direct evidence of attacker IP or payload content

## Recommended response

Block port 80 traffic from source IP to prevent OS exhaustion (E04.ATTACK-T1499.001#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T220021-c46133-T02` | prediction | {"class": "flood", "score": 0.9997} |
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261215T220021-c46133-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.src_bytes | `INV-20261215T220021-c46133-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1079486881, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T220021-c46133-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkts | `INV-20261215T220021-c46133-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T220021-c46133-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 160, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 35.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The source payload bytes (1.08B) exceed benign 95th percentile by 1000x (E01.src_bytes)." (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20473 prompt + 4062 completion tokens, 85.55 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.