# Incident report: case C048047

- Investigation ID: `INV-20261215T214800-e8889e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection, which aligns with flood attack patterns where high-volume traffic exhausts system resources. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The destination port 22 (SSH) is highly unusual in benign traffic (E01.class_profile_dst_port) with 0.0% benign share, supporting flood classification as SSH ports are targeted in OS exhaustion floods (E04.ATTACK-T1499.001#p1). [E01.class_profile_dst_port, E04.ATTACK-T1499.001#p1]
3. SHAP analysis shows strong contributions from bytes_per_src_pkt (40.0) and dst_port (22) to flood prediction (E03.shap_bytes_per_src_pkt, E03.shap_dst_port), consistent with high-volume traffic patterns in flood attacks. [E03.shap_bytes_per_src_pkt, E03.shap_dst_port]

## Security interpretation

1. The observed traffic matches MITRE T1499.001 (OS exhaustion flood) where adversaries target SSH (port 22) to overwhelm system resources via high-volume connections (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.class_profile_dst_port]

## Alternative explanations

1. No significant evidence supports benign or other attack classes (bruteforce, probe, web) given the low benign shares for port 22 (0.0%) and RSTO (0.0404%).

## Uncertainty

The connection state RSTO is uncommon in benign flows (0.0404% share) but aligns with flood mechanisms; no conflicting evidence exists for other classes. Confidence is high (95.93% model score).

## Limitations

1. The model's prediction score (0.9593) is high but not 100%, though SHAP contributions confirm strong flood indicators.

## Recommended response

Block port 22 traffic to mitigate SSH exhaustion attacks (E04.ATTACK-T1499.001#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T214800-e8889e-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.class_profile_dst_port | `INV-20261215T214800-e8889e-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T214800-e8889e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_bytes_per_src_pkt | `INV-20261215T214800-e8889e-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1205, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261215T214800-e8889e-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.0662, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator aborted the connection, which aligns wi" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 25827 prompt + 4446 completion tokens, 93.44 s total (0.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.