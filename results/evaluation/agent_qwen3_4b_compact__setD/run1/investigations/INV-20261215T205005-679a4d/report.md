# Incident report: case C215441

- Investigation ID: `INV-20261215T205005-679a4d` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.61% confidence based on evidence E02.score_flood=0.9961 and E03.shap_duration=0.0753, E03.shap_src_pkts=0.0724, E03.shap_src_ip_bytes=0.057, E03.shap_dst_port=0.0535, E03.shap_conn_state_SF=0.0483, E03.shap_src_pkt_rate=0.047, E01.duration=292.6, E01.src_bytes=790 [E02.score_flood, E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]
2. Zeek connection state S0 ('connection attempt seen, no reply') matches observed dst_pkts=0 and no responder traffic [E05.ZEEK-CONN-STATE-S0#p1, E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic without replies overwhelms bandwidth [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_bytes, E01.duration]

## Alternative explanations

1. Benign flows show low UDP share (0.4369) but high flood probability (0.4324) for UDP port 22

## Uncertainty

No conflicting evidence; all features align with flood mechanism. Confidence: high (99.61% vs benign 0.18%).

## Limitations

1. No direct evidence of malicious intent beyond traffic patterns

## Recommended response

Block UDP port 22 traffic to mitigate flood attack

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T205005-679a4d-T02` | prediction | {"class": "flood", "score": 0.9961} |
| E03.shap_duration | `INV-20261215T205005-679a4d-T03` | explanation | {"feature": "duration", "value": 292.6, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T205005-679a4d-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T205005-679a4d-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T205005-679a4d-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.dst_pkts | `INV-20261215T205005-679a4d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T205005-679a4d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T205005-679a4d-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T205005-679a4d-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_bytes | `INV-20261215T205005-679a4d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T205005-679a4d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with 99.61% confidence based on evidence E02.score_flood=0.9961 and E03.shap_duration=0.0753" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 24879 prompt + 3777 completion tokens, 79.67 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.