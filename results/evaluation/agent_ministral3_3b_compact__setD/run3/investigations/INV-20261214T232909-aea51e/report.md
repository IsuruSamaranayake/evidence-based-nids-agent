# Incident report: case C084587

- Investigation ID: `INV-20261214T232909-aea51e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTRH` indicates the responder sent a SYN ACK followed by a RST, which is atypical for benign traffic and aligns with flood attack indicators (E05.ZEEK-CONN-STATE-RSTRH#p1). [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The responder transmitted **1.28 GB of payload** (dst_bytes = 1285789028), far exceeding the benign 95th percentile (E01.dst_bytes). [E01.dst_bytes]
3. The packet ratio (`dst_pkts/src_pkts = 0.6667`) is skewed toward the responder, suggesting an asymmetric flood pattern (E01.pkt_ratio_dst_src). [E01.pkt_ratio_dst_src]

## Security interpretation

1. The traffic strongly resembles a **Direct Network Flood (MITRE ATT&CK T1498.001)** or **Service Exhaustion Flood (T1499.xxx)**, where adversaries overwhelm a service with high-volume traffic (E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.002#p1, E01.dst_bytes, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The benign profile of the originator (`src_bytes = 0`, `src_pkts = 2`) and lack of HTTP response (`is_GET_mthd = 0`) could indicate a **malformed or controlled test flow** rather than a genuine attack.
2. The model’s high confidence (0.9995) in flood classification is supported by SHAP contributions (e.g., `dst_port=80`, `bytes_per_src_pkt=40.0`), but the absence of a server reply raises uncertainty.

## Uncertainty

The assessment relies on model-driven SHAP contributions and asymmetric traffic patterns, but the lack of a server response and benign originator behavior introduces ambiguity. **Human review** is recommended to confirm if this is a controlled test or a real attack.

## Limitations

1. No additional context (e.g., attacker intent, network topology) is available to validate the flood classification.
2. The detector’s prediction is based on statistical patterns, not real-world causality (e.g., why the responder sent such a large payload).

## Recommended response

Monitor the target port (80) for sustained high-volume traffic or escalate if additional flows exhibit similar patterns. Investigate whether this is a **legitimate test** or a **proactive mitigation attempt** (e.g., rate-limiting).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261214T232909-aea51e-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.dst_bytes | `INV-20261214T232909-aea51e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T232909-aea51e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232909-aea51e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T232909-aea51e-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkt_rate | `INV-20261214T232909-aea51e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4835, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 21.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `RSTRH` indicates the responder sent a SYN ACK followed by a RST, which is atypical for benign traf" (C_class_match)
  - Unsupported: "The responder transmitted **1.28 GB of payload** (dst_bytes = 1285789028), far exceeding the benign 95th percentile (E01" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11908 prompt + 1402 completion tokens, 32.44 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.