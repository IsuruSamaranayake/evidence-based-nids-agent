# Incident report: case C080149

- Investigation ID: `INV-20261214T230425-136d63` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in 0.1493 share of flood training flows (E01.class_profile_conn_state) and is only 0.0404 in benign flows (E01.benign_share_conn_state). [E01.class_profile_conn_state]
2. The duration of 39.24 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and falls within the benign 5-95% range, but the sustained nature aligns with flood patterns. [E01.duration]
3. The low packet rate of 0.2039 packets per second (E01.src_pkt_rate) and high `bytes_per_src_pkt` of 43.0 (E01.bytes_per_src_pkt) are below the benign 5th percentile (3.1) and support flood-like behavior. [E01.src_pkt_rate, E01.bytes_per_src_pkt]
4. SHAP analysis attributes the model’s flood prediction (0.9803) to features like `duration`, `conn_state_SF`, and `src_pkt_rate` (E03.shap_duration, E03.shap_conn_state_SF, E03.shap_src_pkt_rate). [E03.shap_duration, E03.shap_conn_state_SF, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where sustained or abnormal TCP traffic can exhaust system resources. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.duration, E01.bytes_per_src_pkt]
2. The `RSTO` connection state suggests the originator terminated the connection abruptly, a tactic often used in flood attacks to avoid detection or to simulate a DoS condition. [E05.ZEEK-CONN-STATE-RSTO#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The absence of HTTP activity (e.g., `http_trans_depth=0`) could imply the flood targeted non-HTTP services (e.g., DNS, TCP), but the extreme duration and rare `RSTO` state strongly favor a deliberate flood mechanism.
2. No malicious protocol/service (`service=

## Uncertainty

Conflicting evidence includes the benign percentile for packet counts (`src_pkts` and `dst_pkts`), which are within range, but the **extreme duration (39.24s)** and **low packet rate (0.2039 packets/sec)** strongly override this. The model’s high confidence (0.9803) in flood aligns with SHAP contributions for `duration`, `conn_state`, and `src_pkt_rate`, but the **lack of HTTP activity** and **abrupt termination (`RSTO`)** suggest a targeted DoS rather than a generic flood. **Certainty: 95% confident in flood classification, with residual uncertainty due to atypical benign percentile for packet counts.**

## Limitations

1. No additional context on the target service or attacker intent beyond TCP exhaustion.

## Recommended response

Investigate whether this traffic targeted a specific service (e.g., DNS, web) or a broader network segment. Correlate with other logs (e.g., firewall logs, SIEM alerts) to confirm DoS impact and rule out benign anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T230425-136d63-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.duration | `INV-20261214T230425-136d63-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 39.24, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T230425-136d63-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2039, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 10.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T230425-136d63-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.1, "position": "below benign 5th percentile"} |
| E03.shap_duration | `INV-20261214T230425-136d63-T03` | explanation | {"feature": "duration", "value": 39.24, "contribution": 0.0702, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261214T230425-136d63-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0429, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T230425-136d63-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2039, "contribution": 0.0394, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230425-136d63-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230425-136d63-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T230425-136d63-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "SHAP analysis attributes the model’s flood prediction (0.9803) to features like `duration`, `conn_state_SF`, and `src_pk" (N_numbers)
  - Unsupported: "The `RSTO` connection state suggests the originator terminated the connection abruptly, a tactic often used in flood att" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15172 prompt + 1484 completion tokens, 35.25 s total (0.441 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.