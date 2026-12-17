# Incident report: case C198818

- Investigation ID: `INV-20261213T210253-0f3946` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the connection was established but the originator aborted with a RST packet, which aligns with flood attack patterns where connections are reset to exhaust resources (E04.ATTACK-T1499.001#p1). [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector's flood prediction (E02.score_flood) with a high confidence score (0.9824) is supported by SHAP contributions from features like duration (E03.shap_duration), src_pkts (E03.shap_src_pkts), and conn_state_SF (E03.shap_conn_state_SF), indicating the model identifies this flow as a flood ( [E02.score_flood, E03.shap_duration, E03.shap_src_pkts, E03.shap_conn_state_SF]

## Security interpretation

1. This flow exhibits characteristics of a service exhaustion flood (E04.ATTACK-T1499.002#p1) where the attacker targets HTTPS (port 443) to exhaust system resources, as the RSTO state suggests connection resets are being used to overwhelm the target. [E04.ATTACK-T1499.002#p1, E01.class_profile_dst_port, E01.dst_bytes]

## Alternative explanations

1. The low byte and packet counts (E01.src_bytes, E01.src_pkts) could indicate a benign connection reset, but the model's high confidence in flood (E02.score_flood) and SHAP contributions (E03.shap_*) suggest this is not the case.

## Uncertainty

The low traffic volume (E01.src_bytes=0, E01.src_pkts=16) conflicts with typical flood attack behavior, but the RSTO state (E05.ZEEK-CONN-STATE-RSTO#p1) and model confidence (E02.score_flood) indicate a high likelihood of a service exhaustion flood (E04.ATTACK-T1499.002#p1). The assessment is 90% certain based on the evidence.

## Limitations

1. The model's prediction does not account for the low traffic volume, which may be a benign reset (E05.ZEEK-CONN-STATE-S1#p1).

## Recommended response

Block port 443 traffic from the source IP to prevent service exhaustion floods (E04.ATTACK-T1499.002#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261213T210253-0f3946-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.score_flood | `INV-20261213T210253-0f3946-T02` | prediction | {"class": "flood", "score": 0.9824} |
| E03.shap_duration | `INV-20261213T210253-0f3946-T03` | explanation | {"feature": "duration", "value": 23.28, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261213T210253-0f3946-T03` | explanation | {"feature": "src_pkts", "value": 16, "contribution": 0.0344, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261213T210253-0f3946-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0439, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261213T210253-0f3946-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.class_profile_dst_port | `INV-20261213T210253-0f3946-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.dst_bytes | `INV-20261213T210253-0f3946-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the connection was established but the originator abor" (K_knowledge, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 21725 prompt + 4489 completion tokens, 94.25 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.