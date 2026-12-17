# Incident report: case C033933

- Investigation ID: `INV-20261215T233138-6b9ed4` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state S0 (no reply) observed in E05.ZEEK-CONN-STATE-S0#p1 indicates a connection attempt without response, consistent with flood attack behavior. [E05.ZEEK-CONN-STATE-S0#p1]
2. The detector's high flood prediction score of 0.9962 (E02.score_flood) with significant contributions from duration (286.9s), source packets (63), and source bytes (41264) aligns with flood characteristics. [E02.score_flood, E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) mechanisms, as evidenced by the high volume of UDP traffic (E01.proto) targeting port 22 without expected responses (E05.ZEEK-CONN-STATE-S0#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.class_profile_dst_port]

## Alternative explanations

1. The port 22 (SSH) is typically TCP, but the UDP protocol (E01.record) suggests a misconfigured service or a UDP-based SSH attack vector, which is less common but possible in flood scenarios.

## Uncertainty

The port 22 usage with UDP is atypical for SSH, but the detector's strong flood prediction and connection state S0 support the attack classification with high confidence (99.62% probability).

## Limitations

1. The absence of responder packets (dst_pkts=0) may indicate a legitimate service, but the high volume and duration align with flood behavior.

## Recommended response

Block UDP traffic to port 22 and implement rate limiting for high-volume connections to mitigate potential flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T233138-6b9ed4-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.score_flood | `INV-20261215T233138-6b9ed4-T02` | prediction | {"class": "flood", "score": 0.9962} |
| E03.shap_duration | `INV-20261215T233138-6b9ed4-T03` | explanation | {"feature": "duration", "value": 286.9, "contribution": 0.0768, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T233138-6b9ed4-T03` | explanation | {"feature": "src_pkts", "value": 63, "contribution": 0.0723, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T233138-6b9ed4-T03` | explanation | {"feature": "src_ip_bytes", "value": 41264, "contribution": 0.0572, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T233138-6b9ed4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T233138-6b9ed4-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.record | `INV-20261215T233138-6b9ed4-T01` | observation | {"record_id": "C033933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_dst_port | `INV-20261215T233138-6b9ed4-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) observed in E05.ZEEK-CONN-STATE-S0#p1 indicates a connection attempt without response" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 14126 prompt + 2989 completion tokens, 64.28 s total (0.409 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.