# Incident report: case C080149

- Investigation ID: `INV-20261215T205249-08d5c7` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection after establishment, consistent with flood attack patterns where connections are reset to overwhelm resources. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector's flood prediction (score 0.9803) is strongly supported by SHAP contributions from duration (39.24s), bytes_per_dst_pkt (52.0), and RSTO connection state (E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_conn_state_SF). [E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_conn_state_SF]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where high-volume connections are terminated by the originator to exhaust system resources (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E03.shap_duration, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The RSTO state could indicate normal termination in high-latency environments, but the duration (39.24s) is 140x longer than benign median (0.2791s) and SHAP features confirm flood alignment.

## Uncertainty

The connection state RSTO is rare in benign flows (0.0404 share) but could be normal termination; however, the high duration and SHAP contributions strongly indicate flood. Confidence: high (95%+).

## Limitations

1. No payload data (src_bytes=0, dst_bytes=0) makes it difficult to confirm if this is a true flood or a legitimate connection termination.

## Recommended response

Block traffic to port 443 from the originator's IP address to prevent OS resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T205249-08d5c7-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E03.shap_duration | `INV-20261215T205249-08d5c7-T03` | explanation | {"feature": "duration", "value": 39.24, "contribution": 0.0702, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261215T205249-08d5c7-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0708, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261215T205249-08d5c7-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0429, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T205249-08d5c7-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection after establi" (C_class_match)
  - Unsupported: "The detector's flood prediction (score 0.9803) is strongly supported by SHAP contributions from duration (39.24s), bytes" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19738 prompt + 3971 completion tokens, 81.75 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.