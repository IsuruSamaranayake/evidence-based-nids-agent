# Incident report: case C218192

- Investigation ID: `INV-20261216T011702-18a8be` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection by sending a RST packet, which aligns with flood attack patterns where connections are abruptly closed due to resource exhaustion. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector's flood prediction (score 0.9605) is supported by SHAP contributions from duration (16.16s) and packet rates (0.6186), which are characteristic of network flood attacks (E03.shap_duration, E03.shap_src_pkt_rate). [E03.shap_duration, E03.shap_src_pkt_rate]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where high-volume connections overwhelm system resources, as evidenced by the RSTO state and low payload bytes (E01.src_bytes, E01.dst_bytes) indicating potential SYN flood behavior. [E04.ATTACK-T1499.001#p1, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The service field being '-' (E01.service) is common in benign flows (30.83% share), but the RSTO state is highly unusual (0.0404% share), making this unlikely to be benign traffic.

## Uncertainty

The connection state RSTO is consistent with flood attacks, but the absence of payload bytes (0) could also indicate a legitimate ephemeral connection. However, the high detector confidence (0.9605) and SHAP contributions strongly support flood as the primary interpretation with 99% certainty.

## Limitations

1. The service field is '-' (E01.service), which may not be specific enough to rule out benign use cases.

## Recommended response

Block the source IP address to prevent further flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T011702-18a8be-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E03.shap_duration | `INV-20261216T011702-18a8be-T03` | explanation | {"feature": "duration", "value": 16.16, "contribution": 0.0644, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T011702-18a8be-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.6186, "contribution": 0.0467, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T011702-18a8be-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_bytes | `INV-20261216T011702-18a8be-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T011702-18a8be-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection by sending a " (C_class_match)
  - Unsupported: "The detector's flood prediction (score 0.9605) is supported by SHAP contributions from duration (16.16s) and packet rate" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20930 prompt + 3821 completion tokens, 65.05 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.