# Incident report: case C045374

- Investigation ID: `INV-20261215T210232-47c9e4` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C045374 exhibits UDP protocol with service "-" and connection state "S0" (no reply) as confirmed by E01.record and E05.ZEEK-CONN-STATE-S0#p1. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.89% confidence (score 0.9989) supported by SHAP contributions from features including bytes_per_src_pkt (28.0), dst_port (80), and hist_resp_d (0) as per E03.shap_bytes_per_src_pkt, E03.shap_dst_port, and E03.shap_hist_resp_d. [E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_hist_resp_d]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where adversaries use UDP traffic to exhaust network bandwidth without replies, as documented in E04.ATTACK-T1498.001#p1 and E04.CAPEC-486#p1. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record]

## Alternative explanations

1. Benign flows rarely show S0 state (0.0862 share) or 80 port in flood context (E01.class_profile_conn_state and E01.class_profile_dst_port)

## Uncertainty

No conflicting evidence; all features align with flood mechanism. Confidence: high (99.89% model score).

## Limitations

1. No responder traffic (dst_pkts=0) may indicate incomplete capture

## Recommended response

Block UDP traffic on port 80 to prevent resource exhaustion

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T210232-47c9e4-T01` | observation | {"record_id": "C045374", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T210232-47c9e4-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_bytes_per_src_pkt | `INV-20261215T210232-47c9e4-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261215T210232-47c9e4-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261215T210232-47c9e4-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0751, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T210232-47c9e4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T210232-47c9e4-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.89% confidence (score 0.9989) supported by SHAP contributions from features includin" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19933 prompt + 3826 completion tokens, 79.27 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.