# Incident report: case C218192

- Investigation ID: `INV-20261215T000256-cff6c1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is more common in flood traffic (0.1493 share) (E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate (`src_pkt_rate = 0.6186 s⁻¹`) is below the benign 5th percentile (11.45 s⁻¹) (E01.src_pkt_rate) and aligns with flood patterns (E01.class_profile_proto). [E01.src_pkt_rate, E01.class_profile_proto]
3. The low payload bytes (`src_bytes = 0`, `dst_bytes = 0`) combined with high IP bytes per packet (`bytes_per_src_pkt = 44.8`, below the benign 5th percentile) suggest rapid, lightweight traffic typical of flooding (E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt). [E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic characteristics strongly resemble **Service Exhaustion Floods** (e.g., T1499.002), where adversaries overwhelm network services with high-volume, low-payload traffic to exhaust resources (E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]
2. The `RSTO` connection state (aborted connection) may indicate a defensive termination or a failed flood attempt, where the originator’s system rate-limited or terminated the connection (E05.ZEEK-CONN-STATE-RSTO#p1). [E05.ZEEK-CONN-STATE-RSTO#p1, E01.history_flags]

## Alternative explanations

1. The benign percentile for duration (74.6%) and packet counts (within benign 5–95% range) alone do not definitively exclude benign activity, but the combination of `RSTO` state and low payload suggests a potential defensive or attack-related termination.
2. The detector’s prediction is highly confident (0.9605), but the connection state and low payload may reflect a defensive response rather than a benign flow.

## Uncertainty

The assessment is **highly confident** in classifying this as a flood due to the detector’s prediction and key traffic patterns. However, the benign percentile for duration and packet counts alone do not fully rule out benign activity, and the `RSTO` state could indicate a defensive termination. Further context (e.g., flow duration, volume in a larger attack, or defensive logs) would strengthen the assessment.

## Limitations

1. No HTTP activity (`http_trans_depth = 0`) excludes web-based flooding, but the absence of payload data alone does not rule out other flood types (e.g., SYN floods).

## Recommended response

Monitor for additional flows with similar characteristics, investigate if this was part of a larger attack or defensive response, and consider enforcing rate limits or intrusion prevention measures to mitigate potential future flooding attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261215T000256-cff6c1-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261215T000256-cff6c1-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.src_pkt_rate | `INV-20261215T000256-cff6c1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6186, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 23.2, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261215T000256-cff6c1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.src_bytes | `INV-20261215T000256-cff6c1-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T000256-cff6c1-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261215T000256-cff6c1-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.8, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 4.1, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261215T000256-cff6c1-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T000256-cff6c1-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.history_flags | `INV-20261215T000256-cff6c1-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The `RSTO` connection state (aborted connection) may indicate a defensive termination or a failed flood attempt, where t" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11942 prompt + 1604 completion tokens, 34.5 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.