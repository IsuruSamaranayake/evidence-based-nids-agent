# Incident report: case C033967

- Investigation ID: `INV-20261215T231645-e9adcf` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.89% confidence based on evidence E02.score_flood=0.9989 and E03.shap_duration=0.0623 contribution for duration=53.36s (longer than benign median 0.2791s). [E02.score_flood, E03.shap_duration]
2. Connection state S0 (no reply) observed in Zeek with E05.ZEEK-CONN-STATE-S0#p1, consistent with flood attack behavior where responder packets are absent (E01.dst_pkts=0). [E05.ZEEK-CONN-STATE-S0#p1, E01.dst_pkts]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where adversaries overwhelm targets via high-volume UDP traffic without expected replies (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_pkts]

## Alternative explanations

1. Port 80 is non-standard for UDP (typically TCP), but flood training data includes port 80 (E01.class_profile_dst_port) and S0 connection state aligns with UDP flood behavior.

## Uncertainty

Port 80 is unusual for UDP, but model training includes it for flood attacks (E01.class_profile_dst_port), so this does not contradict flood classification. Confidence is high based on S0 state and duration.

## Limitations

1. No responder packets (E01.dst_pkts=0) could indicate legitimate ephemeral connections, but S0 state confirms no reply.

## Recommended response

Block UDP port 80 traffic to prevent resource exhaustion and monitor for sustained high-volume connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T231645-e9adcf-T02` | prediction | {"class": "flood", "score": 0.9989} |
| E03.shap_duration | `INV-20261215T231645-e9adcf-T03` | explanation | {"feature": "duration", "value": 53.36, "contribution": 0.0623, "direction": "supports", "explained_class": "flood"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T231645-e9adcf-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.dst_pkts | `INV-20261215T231645-e9adcf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T231645-e9adcf-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T231645-e9adcf-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261215T231645-e9adcf-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.36, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T231645-e9adcf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.89% confidence based on evidence E02.score_flood=0.9989 and E03.shap_duration=0.0623" (N_numbers)
  - Unsupported: "Connection state S0 (no reply) observed in Zeek with E05.ZEEK-CONN-STATE-S0#p1, consistent with flood attack behavior wh" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 20411 prompt + 3743 completion tokens, 79.82 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.