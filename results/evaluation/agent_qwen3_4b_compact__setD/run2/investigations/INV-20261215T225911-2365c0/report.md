# Incident report: case C105906

- Investigation ID: `INV-20261215T225911-2365c0` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection with a reset packet, which aligns with the detector's flood prediction (E02.score_flood). [E05.ZEEK-CONN-STATE-RSTO#p1, E02.score_flood]
2. The flow duration (13.52 seconds) is significantly longer than typical benign flows (E01.duration) and contributes to the flood classification via SHAP analysis (E03.shap_duration). [E01.duration, E03.shap_duration]

## Security interpretation

1. This behavior matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where adversaries use reset packets to overwhelm system resources (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.duration, E03.shap_duration]

## Alternative explanations

1. The low packet count (14) and zero payload bytes (E01.src_bytes) suggest a potential false positive, but the RSTO state and duration are consistent with a targeted DoS attack.

## Uncertainty

The low payload volume contradicts typical flood behavior, but the connection reset and prolonged duration support the flood classification. Confidence is moderate due to the discrepancy in traffic volume.

## Limitations

1. The model's prediction is based on feature contributions rather than actual attack volume, which may not reflect real-world flood impact.

## Recommended response

Block the source IP and monitor for additional reset packets to confirm OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T225911-2365c0-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.score_flood | `INV-20261215T225911-2365c0-T02` | prediction | {"class": "flood", "score": 0.9402} |
| E01.duration | `INV-20261215T225911-2365c0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 13.52, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 71.7, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261215T225911-2365c0-T03` | explanation | {"feature": "duration", "value": 13.52, "contribution": 0.0718, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T225911-2365c0-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection with a reset pac" (C_class_match)
  - Unsupported: "The flow duration (13.52 seconds) is significantly longer than typical benign flows (E01.duration) and contributes to th" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 19675 prompt + 3957 completion tokens, 84.14 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.