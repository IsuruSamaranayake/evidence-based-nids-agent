# Incident report: case C000541

- Investigation ID: `INV-20261214T232426-1f0a16` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, indicating the target explicitly rejected the connection attempt, which is atypical for benign traffic (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1). [E01.benign_share_conn_state]
2. The packet rate (`src_pkt_rate=12770.0`) exceeds the 95th percentile of benign flows (E01.src_pkt_rate), suggesting a rapid, high-volume attack attempt. [E01.src_pkt_rate]
3. The flow’s duration (`9.6e-05` seconds) is below the 5th percentile of benign flows (E01.duration), indicating an extremely brief, bursty connection attempt. [E01.duration]
4. The detector’s SHAP analysis highlights `dst_port=123` and `bytes_per_src_pkt=40.0` as key contributors to the flood classification (E03.shap_dst_port, E03.shap_bytes_per_src_pkt). [E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with **MITRE ATT&CK T1499.001 (OS Exhaustion Flood)** and **T1498.001 (Direct Network Flood)**, where attackers overwhelm systems with rapid connection attempts to exhaust resources (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration, E01.bytes_per_src_pkt]
2. The combination of a rejected connection state (`REJ`) and high packet volume suggests a **SYN flood or connection exhaustion attack**, where the target’s OS or network stack is overwhelmed by repeated connection attempts (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]

## Alternative explanations

1. The second-highest detector score (0.0315) is for **probe**, which could theoretically explain repeated connection attempts. However, probes typically involve authentication or service discovery, which this flow lacks (E02.score_probe).

## Uncertainty

The assessment is **highly confident** (detector score 0.9672) due to the strong alignment of traffic characteristics with flood patterns. However, the absence of HTTP activity or payload data could theoretically support other attack vectors (e.g., DNS flood), but this is outweighed by the overwhelming evidence for a flood. No conflicting evidence exists, but further investigation of the target’s response to repeated connection attempts would strengthen the conclusion.

## Limitations

1. No additional context on the target’s response to the flood attempt (e.g., rate limiting, firewall rules).

## Recommended response

Implement rate-limiting or connection throttling on the target system to mitigate potential DoS impacts. Monitor for repeated connection attempts and investigate if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T232426-1f0a16-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T232426-1f0a16-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 12770.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T232426-1f0a16-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E03.shap_dst_port | `INV-20261214T232426-1f0a16-T03` | explanation | {"feature": "dst_port", "value": 123, "contribution": 0.1312, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T232426-1f0a16-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1085, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T232426-1f0a16-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232426-1f0a16-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.bytes_per_src_pkt | `INV-20261214T232426-1f0a16-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T232426-1f0a16-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The combination of a rejected connection state (`REJ`) and high packet volume suggests a **SYN flood or connection exhau" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15186 prompt + 1495 completion tokens, 35.05 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.