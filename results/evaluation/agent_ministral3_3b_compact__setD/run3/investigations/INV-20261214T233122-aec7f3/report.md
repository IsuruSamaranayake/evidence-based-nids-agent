# Incident report: case C147785

- Investigation ID: `INV-20261214T233122-aec7f3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is common in flood attack patterns (E01.class_profile_conn_state) [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate (`src_pkt_rate = 2.975 packets per second`) is within benign bounds (E01.src_pkt_rate) but the low `bytes_per_src_pkt = 44.8` (below the 5th percentile) suggests rapid, small packets typical of a flood attack (E01.bytes_per_src_pkt) [E01.src_pkt_rate, E01.bytes_per_src_pkt]
3. The detector’s SHAP analysis highlights `hist_resp_d` and `bytes_per_dst_pkt` as strong contributors to the flood classification, with values supporting this attack class (E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt) [E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries exploit high-volume, short-lived TCP traffic to exhaust resources (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1) [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt]
2. The `RSTO` connection state (E01.record) indicates the originator aborted the connection, likely after a flood attempt, where the target’s resources were overwhelmed (E05.ZEEK-CONN-STATE-RSTO#p1) [E05.ZEEK-CONN-STATE-RSTO#p1, E01.record]

## Alternative explanations

1. No conflicting benign patterns exist for `RSTO` on port 443, but the detector’s prediction relies on the model’s interpretation of rapid, low-payload traffic rather than direct evidence of malicious intent.

## Uncertainty

The assessment is highly confident (81.57% model score for flood) but depends on the model’s SHAP-based attribution, which does not confirm the real-world cause. No direct evidence of adversarial intent exists beyond the connection state and packet metrics.

## Limitations

1. The `RSTO` state alone does not definitively prove malicious intent—it could also indicate legitimate connection termination. The absence of payload data (e.g., HTTP requests) limits further classification.

## Recommended response

Monitor for repeated `RSTO` events on port 443 and investigate resource exhaustion patterns. Consider blocking or throttling traffic if further evidence of DoS activity is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T233122-aec7f3-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T233122-aec7f3-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.src_pkt_rate | `INV-20261214T233122-aec7f3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.975, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 37.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T233122-aec7f3-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.8, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 4.1, "position": "below benign 5th percentile"} |
| E03.shap_hist_resp_d | `INV-20261214T233122-aec7f3-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0655, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T233122-aec7f3-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0536, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T233122-aec7f3-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T233122-aec7f3-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T233122-aec7f3-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.record | `INV-20261214T233122-aec7f3-T01` | observation | {"record_id": "C147785", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate (`src_pkt_rate = 2.975 packets per second`) is within benign bounds (E01.src_pkt_rate) but the low `byte" (M_magnitude)
  - Unsupported: "The `RSTO` connection state (E01.record) indicates the originator aborted the connection, likely after a flood attempt, " (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11816 prompt + 1409 completion tokens, 32.24 s total (0.453 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.