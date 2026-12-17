# Incident report: case C198818

- Investigation ID: `INV-20261214T104351-7caf76` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTO' (aborted by originator) is rare in benign flows (0.0404 share) but aligns with a potential DoS attempt if sustained traffic precedes termination. [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-RSTO#p1]
2. Low payload bytes (0 bytes sent by both originator and responder) and minimal packet volume (16 src_pkts, 12 dst_pkts) are atypical for a high-volume flood attack, which typically exhibits sustained traffic. [E01.src_bytes, E01.dst_bytes, E01.src_pkts, E01.dst_pkts]
3. The detector’s strong flood prediction (score 0.9824) conflicts with the connection’s abrupt termination and low payloads, suggesting atypical behavior for a sustained DoS attack. [E02.prediction, E01.src_bytes, E01.dst_bytes, E01.duration]

## Security interpretation

1. The connection’s abrupt termination (`RSTO`) could indicate a DoS attempt if part of a larger flood sequence, but the lack of sustained traffic suggests it may be benign or misconfigured. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.duration, E01.src_bytes, E01.dst_bytes]
2. The low bytes-per-packet (43.0) is below the 5th percentile for benign flows, raising suspicion of an anomaly but not definitively an attack. [E04.ATTACK-T1498.001#p1, E01.bytes_per_src_pkt]

## Alternative explanations

1. The connection may be benign due to low payloads and moderate packet volume, but the detector’s strong flood prediction suggests residual uncertainty.
2. Misconfiguration or a brief, non-malicious interaction (e.g., a failed test connection) could explain the `RSTO` state.

## Uncertainty

Conflicting evidence exists: the detector’s high flood score contrasts with the low payloads and abrupt termination. **No definitive classification** can be made without additional context or deeper inspection of surrounding traffic patterns. The model’s prediction may be influenced by atypical behavior, warranting human review.

## Limitations

1. UNAVAILABLE REQUIRED EVIDENCE: explain_prediction

## Recommended response

Re-evaluate with additional traffic context or human review to determine if this is a benign anomaly, a misconfigured connection, or part of a larger attack sequence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T104351-7caf76-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T104351-7caf76-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_bytes | `INV-20261214T104351-7caf76-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T104351-7caf76-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T104351-7caf76-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T104351-7caf76-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T104351-7caf76-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9824, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261214T104351-7caf76-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T104351-7caf76-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T104351-7caf76-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T104351-7caf76-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.bytes_per_src_pkt | `INV-20261214T104351-7caf76-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.1, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTO' (aborted by originator) is rare in benign flows (0.0404 share) but aligns with a potential D" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 28561 prompt + 2195 completion tokens, 48.64 s total (0.038 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.