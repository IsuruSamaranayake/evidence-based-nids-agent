# Incident report: case C037657

- Investigation ID: `INV-20261215T204508-724bc9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits UDP protocol with connection state S0 (no reply) as observed by Zeek (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.89% confidence (E02.score_flood) supported by SHAP contributions from UDP-specific features including `bytes_per_src_pkt` (28.0), `dst_port` (80), and `duration` (53.33s) (E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_duration). [E02.score_flood, E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_duration]

## Security interpretation

1. This behavior matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where adversaries use UDP to overwhelm bandwidth without expecting replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E03.shap_bytes_per_src_pkt, E03.shap_dst_port]

## Alternative explanations

1. Benign UDP flows with S0 are rare (0.0862 share) but possible in network configurations (E01.class_profile_conn_state).

## Uncertainty

No conflicting evidence exists; the flow's UDP characteristics and lack of response align with flood behavior without benign alternatives. Confidence: high (99.89% model score).

## Limitations

1. No direct response packets observed (dst_pkts=0) could indicate legitimate UDP traffic in some contexts.

## Recommended response

Block UDP port 80 traffic from source IP to prevent resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T204508-724bc9-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.score_flood | `INV-20261215T204508-724bc9-T02` | prediction | {"class": "flood", "score": 0.9989} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T204508-724bc9-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0796, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261215T204508-724bc9-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0771, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261215T204508-724bc9-T03` | explanation | {"feature": "duration", "value": 53.33, "contribution": 0.0632, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T204508-724bc9-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T204508-724bc9-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 26237 prompt + 4398 completion tokens, 90.56 s total (0.411 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.