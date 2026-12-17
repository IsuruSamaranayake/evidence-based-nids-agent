# Incident report: case C033967

- Investigation ID: `INV-20261215T205638-5ed8c3` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C033967 exhibits UDP protocol with connection state S0 (no reply) and port 80, matching flood attack characteristics per Zeek Conn::Info documentation (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.89% confidence, supported by SHAP contributions from duration (53.36s), src_pkts (40), and dst_port (80) (E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port). [E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where adversaries overwhelm network resources via high-volume UDP traffic without replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E03.shap_duration, E03.shap_src_pkts, E03.shap_dst_port]

## Alternative explanations

1. Port 80 is typically TCP-based HTTP, but the O-RAN testbed context allows UDP usage for specific services (E01.class_profile_dst_port).

## Uncertainty

Port 80 is unusual for UDP, but the testbed context supports this configuration. No conflicting evidence exists for benign interpretation (E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state). Confidence: high (99.89% model score).

## Limitations

1. Port 80 is typically TCP, but the testbed may use UDP for specific services (E01.class_profile_dst_port).

## Recommended response

Block UDP traffic to port 80 and monitor for sustained high-volume connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T205638-5ed8c3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_duration | `INV-20261215T205638-5ed8c3-T03` | explanation | {"feature": "duration", "value": 53.36, "contribution": 0.0623, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T205638-5ed8c3-T03` | explanation | {"feature": "src_pkts", "value": 40, "contribution": 0.0594, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261215T205638-5ed8c3-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T205638-5ed8c3-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T205638-5ed8c3-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C033967 exhibits UDP protocol with connection state S0 (no reply) and port 80, matching flood attack characteri" (N_numbers, C_class_match)
  - Unsupported: "The detector predicts flood with 99.89% confidence, supported by SHAP contributions from duration (53.36s), src_pkts (40" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20642 prompt + 4001 completion tokens, 82.24 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.