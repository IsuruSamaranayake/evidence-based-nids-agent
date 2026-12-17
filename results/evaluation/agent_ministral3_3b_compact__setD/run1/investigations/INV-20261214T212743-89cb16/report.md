# Incident report: case C048047

- Investigation ID: `INV-20261214T212743-89cb16` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` (originator aborted the connection) occurs in 0.1493 share of flood training flows (E01.class_profile_conn_state) but only 0.0404 in benign flows (E01.benign_share_conn_state). [E01.class_profile_conn_state]
2. The `bytes_per_src_pkt` value of 40.0 is below the 5th percentile of benign flows (5th percentile = 46.87, benign percentile = 1.5) and strongly supports the flood class prediction (E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt). [E01.bytes_per_src_pkt, E03.shap_bytes_per_src_pkt]
3. The detector’s high confidence (score 0.9593) in flood classification is driven by features like `dst_port=22` (common in flood training data, 0.079 share, E01.class_profile_dst_port) and `conn_state_RSTO` (E05.ZEEK-CONN-STATE-RSTO#p1). [E01.class_profile_dst_port, E05.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. The observed traffic resembles a **Service Exhaustion Flood (T1499.002)** targeting SSH (port 22), where adversaries overwhelm a service with rapid, short-lived bursts before abruptly terminating connections (E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.002#p1, E01.class_profile_dst_port]
2. The abrupt termination (`RSTO`) and low-volume burst align with **Direct Network Flood (T1498.001)**, where adversaries exploit OS/network resource exhaustion via high-rate, transient traffic (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.class_profile_conn_state, E01.duration]

## Alternative explanations

1. The benign percentile for `duration` (0.024s) and `src_pkt_rate` (157.6 pps) is within the benign range, but the detector’s explanation prioritizes `bytes_per_src_pkt` and `RSTO` as flood indicators, which may not fully account for benign short-lived connections (E01.duration, E01.src_pkt_rate).

## Uncertainty

The assessment relies on a single, low-volume burst with a rare connection state (`RSTO`), which could represent either a benign short-lived connection or a controlled flood attempt. The detector’s SHAP analysis (E03.explanation) highlights `bytes_per_src_pkt` as the dominant feature, but benign flows can exhibit similarly low values if the connection is brief. **Confidence: 75% (moderate certainty due to conflicting benign/attack feature distributions).**

## Limitations

1. Lack of sustained traffic or repeated bursts to confirm a persistent DoS pattern.
2. No additional context (e.g., attacker intent, target system state) to validate the flood hypothesis.

## Recommended response

Monitor for repeated or escalated SSH traffic and validate with network logs to confirm if this was a one-off exhaustion attempt or part of a larger flood campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T212743-89cb16-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.bytes_per_src_pkt | `INV-20261214T212743-89cb16-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T212743-89cb16-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1205, "direction": "supports", "explained_class": "flood"} |
| E01.class_profile_dst_port | `INV-20261214T212743-89cb16-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T212743-89cb16-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T212743-89cb16-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T212743-89cb16-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261214T212743-89cb16-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.02438, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 24.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector’s high confidence (score 0.9593) in flood classification is driven by features like `dst_port=22` (common i" (N_numbers, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15140 prompt + 1467 completion tokens, 35.15 s total (0.503 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.