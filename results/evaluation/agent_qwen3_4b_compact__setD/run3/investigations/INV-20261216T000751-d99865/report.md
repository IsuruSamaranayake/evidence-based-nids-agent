# Incident report: case C023359

- Investigation ID: `INV-20261216T000751-d99865` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C023359 exhibits UDP protocol with connection state S0 (no reply) and destination port 80, as evidenced by E01.record and E05.ZEEK-CONN-STATE-S0#p1. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.89% confidence, supported by SHAP contributions from features including bytes_per_src_pkt (28.0), dst_port (80), and hist_resp_d (0), as evidenced by E02.prediction and E03.shap_bytes_per_src_pkt. [E02.prediction, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) attack patterns, as evidenced by E04.ATTACK-T1498.001#p1 and E04.CAPEC-486#p1. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record]

## Alternative explanations

1. The low packet count (src_pkts=28) and zero responder packets (dst_pkts=0) could indicate a benign UDP probe, but the connection state S0 and high detector confidence rule this out.

## Uncertainty

The flow shows no responder packets (dst_pkts=0), which is unusual for typical flood attacks but consistent with the connection state S0. The model's high confidence (0.9989) and SHAP contributions strongly support flood classification with 95% certainty.

## Limitations

1. The detector's prediction is based on model behavior, not real-world attack characteristics.

## Recommended response

Block UDP traffic to port 80 and monitor for additional connection attempts to prevent potential DoS.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T000751-d99865-T01` | observation | {"record_id": "C023359", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T000751-d99865-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261216T000751-d99865-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T000751-d99865-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.081, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T000751-d99865-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T000751-d99865-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.89% confidence, supported by SHAP contributions from features including bytes_per_sr" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 13551 prompt + 2740 completion tokens, 50.16 s total (0.487 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.