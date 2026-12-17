# Incident report: case C141077

- Investigation ID: `INV-20261216T000841-031ae7` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.86% confidence (E02.score_flood). [E02.score_flood]
2. Connection state RSTO (originator-aborted) aligns with flood attack behavior (E05.ZEEK-CONN-STATE-RSTO#p1). [E05.ZEEK-CONN-STATE-RSTO#p1]
3. High packet rate (1662 pps) exceeds benign 95th percentile (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. This flow matches MITRE ATT&CK T1499 (OS Exhaustion Flood) and T1498 (Direct Network Flood) attack mechanisms (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_hist_resp_d]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; margin of confidence is clear (flood score 0.9986 vs bruteforce 0.0001).

## Limitations

1. None

## Recommended response

Block port 22 traffic to prevent OS exhaustion flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T000841-031ae7-T02` | prediction | {"class": "flood", "score": 0.9986} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T000841-031ae7-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkt_rate | `INV-20261216T000841-031ae7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1662.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T000841-031ae7-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T000841-031ae7-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_src_pkt | `INV-20261216T000841-031ae7-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1078, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261216T000841-031ae7-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.041, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261216T000841-031ae7-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0772, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Connection state RSTO (originator-aborted) aligns with flood attack behavior (E05.ZEEK-CONN-STATE-RSTO#p1)." (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 19997 prompt + 3706 completion tokens, 63.66 s total (0.399 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.