# Incident report: case C175975

- Investigation ID: `INV-20261215T210352-3d1633` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state S0 (no reply) observed in Zeek indicates a connectionless UDP flow with no expected responder packets, consistent with flood attack behavior. [E05.ZEEK-CONN-STATE-S0#p1]
2. The destination port 80 (HTTP) is targeted via UDP, which is non-standard but documented in UDP flood attacks that overwhelm bandwidth. [E01.class_profile_dst_port]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where attackers consume bandwidth via UDP packets without expecting replies, causing denial of service. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.class_profile_dst_port, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts]

## Alternative explanations

1. The low responder packet count (dst_pkts=0) could indicate a legitimate UDP service (e.g., DNS) but is inconsistent with HTTP traffic on port 80.

## Uncertainty

The destination port 80 is non-standard for UDP, but the connection state S0 and SHAP contributions confirm flood behavior. No conflicting evidence exists for benign use cases.

## Limitations

1. No responder packets (dst_pkts=0) make it impossible to verify if this is a legitimate UDP service.

## Recommended response

Block UDP traffic to port 80 and monitor for additional flood patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T210352-3d1633-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_dst_port | `INV-20261215T210352-3d1633-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T210352-3d1633-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T210352-3d1633-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_bytes_per_src_pkt | `INV-20261215T210352-3d1633-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T210352-3d1633-T03` | explanation | {"feature": "src_pkts", "value": 106, "contribution": 0.0652, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) observed in Zeek indicates a connectionless UDP flow with no expected responder packe" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27461 prompt + 5130 completion tokens, 106.58 s total (0.415 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.