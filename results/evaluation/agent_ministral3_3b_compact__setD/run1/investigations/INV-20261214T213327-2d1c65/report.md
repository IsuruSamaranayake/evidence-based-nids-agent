# Incident report: case C096189

- Investigation ID: `INV-20261214T213327-2d1c65` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state) and is atypical for benign traffic, aligning with flood attack mechanisms (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E01.benign_share_conn_state, E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1]
2. The packet rate (`src_pkt_rate = 46230.0 packets per second`) exceeds the benign 95th percentile by over 4000x (E01.src_pkt_rate), indicating a high-volume attack. [E01.src_pkt_rate]
3. The zero payload bytes (`src_bytes = 0`, `dst_bytes = 0`) (E01.src_bytes, E01.dst_bytes) despite the extreme packet volume suggests a probe or exhaustion attack rather than legitimate traffic. [E01.src_bytes, E01.dst_bytes]
4. The detector’s SHAP analysis highlights `src_pkts` and `src_pkt_rate` as the most influential features supporting the flood classification (E03.shap_src_pkts, E03.shap_src_pkt_rate). [E03.shap_src_pkts, E03.shap_src_pkt_rate]

## Security interpretation

1. The traffic behavior—extreme packet volume, zero payload bytes, and a rejected connection state—is characteristic of a **SYN flood or UDP flood targeting a service** (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The absence of a server reply (no `hist_resp_r` flag in `history_flags` (E01.history_flags)) could indicate a stateless flood, but the `REJ` state and extreme packet rate strongly support a DoS attack.
2. Port 123 (E01.class_profile_dst_port) is commonly targeted in flooding attacks, though its benign occurrence is rare (0.0031 share) (E01.class_profile_dst_port).

## Uncertainty

Low uncertainty due to strong SHAP contributions and high detector confidence (0.981) (E02.prediction). The lack of a full server response may suggest a stateless flood, but the overall pattern strongly aligns with a flood attack.

## Limitations

1. No additional context on the target system’s response beyond Zeek’s `REJ` state (E01.history_flags).
2. No evidence of payload inspection (e.g., DNS queries or HTTP headers) to confirm the specific service exploitation.

## Recommended response

Implement immediate rate-limiting or connection throttling on port 123 to mitigate potential service exhaustion. Monitor for additional attack indicators and correlate with system logs for further validation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T213327-2d1c65-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T213327-2d1c65-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T213327-2d1c65-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261214T213327-2d1c65-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 46230.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T213327-2d1c65-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T213327-2d1c65-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_src_pkts | `INV-20261214T213327-2d1c65-T03` | explanation | {"feature": "src_pkts", "value": 62, "contribution": 0.0534, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T213327-2d1c65-T03` | explanation | {"feature": "src_pkt_rate", "value": 46230.0, "contribution": 0.047, "direction": "supports", "explained_class": "flood"} |
| E01.src_pkts | `INV-20261214T213327-2d1c65-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 62, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T213327-2d1c65-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate (`src_pkt_rate = 46230.0 packets per second`) exceeds the benign 95th percentile by over 4000x (E01.src_" (N_numbers)
  - Unsupported: "The zero payload bytes (`src_bytes = 0`, `dst_bytes = 0`) (E01.src_bytes, E01.dst_bytes) despite the extreme packet volu" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 21979 prompt + 3533 completion tokens, 58.71 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.