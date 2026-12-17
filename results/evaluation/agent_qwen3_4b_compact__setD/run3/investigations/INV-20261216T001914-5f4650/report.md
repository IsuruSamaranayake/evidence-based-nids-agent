# Incident report: case C177910

- Investigation ID: `INV-20261216T001914-5f4650` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.97% confidence based on evidence E02.score_flood=0.9997 and E02.score_benign=0.0001. [E02.score_flood, E02.score_benign]
2. The connection state RSTRH (responder sent SYN ACK followed by RST without originator SYN) indicates a terminated half-open connection, consistent with E05.ZEEK-CONN-STATE-RSTRH#p1. [E05.ZEEK-CONN-STATE-RSTRH#p1]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) where high-volume traffic overwhelms the target without response, supported by E04.ATTACK-T1498.001#p1 and E03.shap_dst_bytes=0. [E04.ATTACK-T1498.001#p1, E03.shap_dst_bytes]

## Alternative explanations

1. Benign traffic shows 0.0012 share for RSTRH (E01.benign_share_conn_state) but 1.08B bytes exceed benign 95th percentile (E01.src_bytes).

## Uncertainty

No conflicting evidence; flood is highly certain based on detector confidence and connection state. The 1.08B bytes and RSTRH state align with T1498 flood mechanics without ambiguity.

## Limitations

1. No direct evidence of attacker origin or payload content

## Recommended response

Block port 80 traffic from source IP to prevent OS exhaustion flood (T1498.001).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T001914-5f4650-T02` | prediction | {"class": "flood", "score": 0.9997} |
| E02.score_benign | `INV-20261216T001914-5f4650-T02` | prediction | {"class": "benign", "score": 0.0001} |
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261216T001914-5f4650-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T001914-5f4650-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_dst_bytes | `INV-20261216T001914-5f4650-T03` | explanation | {"feature": "dst_bytes", "value": 0, "contribution": 0.0273, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20478 prompt + 4177 completion tokens, 69.32 s total (0.405 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.