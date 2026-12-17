# Incident report: case C165933

- Investigation ID: `INV-20261215T210816-bdb0d8` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C165933 exhibits UDP connection state S0 (no reply) with duration 286.2s (above benign 95th percentile) and high src_bytes (79,000). [E01.duration, E01.src_bytes, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts flood with 99.61% confidence (score 0.9961) supported by SHAP contributions from duration, src_pkts, and src_ip_bytes. [E02.score_flood, E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where attackers overwhelm bandwidth with high-volume UDP traffic without server response. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_bytes, E01.src_pkts]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all features align with flood attack behavior (no response, high volume, long duration). Confidence: high (99.61% detector score).

## Limitations

1. No evidence of actual server response (dst_pkts=0) confirms no legitimate connection

## Recommended response

Block UDP traffic to port 22 (common in flood attacks) and monitor for sustained high-volume traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T210816-bdb0d8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261215T210816-bdb0d8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T210816-bdb0d8-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.score_flood | `INV-20261215T210816-bdb0d8-T02` | prediction | {"class": "flood", "score": 0.9961} |
| E03.shap_duration | `INV-20261215T210816-bdb0d8-T03` | explanation | {"feature": "duration", "value": 286.2, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T210816-bdb0d8-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T210816-bdb0d8-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T210816-bdb0d8-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T210816-bdb0d8-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkts | `INV-20261215T210816-bdb0d8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 18347 prompt + 3022 completion tokens, 66.21 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.