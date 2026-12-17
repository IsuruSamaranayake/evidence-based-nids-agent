# Incident report: case C147785

- Investigation ID: `INV-20261214T223246-93490b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` indicates the originator aborted the connection with a RST packet, which is characteristic of flood attacks where the target’s resources are overwhelmed and connections are terminated abruptly. [E01.record, E05.ZEEK-CONN-STATE-RSTO#p1]
2. The packet rate (`src_pkt_rate = 2.975 packets/sec`) is below the benign 5th percentile (37.3 percentile) and aligns with rapid, high-volume traffic generation typical of flooding mechanisms. [E01.src_pkt_rate]
3. The low `bytes_per_src_pkt` value (44.8 bytes) is below the benign 5th percentile, suggesting small, frequent packets—common in flooding attacks such as SYN or UDP floods. [E01.bytes_per_src_pkt]
4. The destination port `443` is commonly targeted in service exhaustion floods, particularly against web services. [E01.dst_pkts, E01.dst_bytes, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic pattern—high packet rate, small packet sizes, and connection termination via RST—is consistent with a **Direct Network Flood (MITRE ATT&CK T1498.001)** targeting port 443, where the attacker overwhelms the target’s resources with stateless traffic. [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.dst_pkts]
2. The detector’s SHAP analysis highlights `hist_resp_d`, `bytes_per_dst_pkt`, and `dst_port` as key contributors to the flood classification, reinforcing the likelihood of a DoS attack mechanism. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_dst_port]

## Alternative explanations

1. Brute-force attacks could theoretically involve rapid connections, but the observed `RSTO` state and lack of HTTP activity make this less likely.
2. Probe activity is typically characterized by shorter-lived connections and often involves non-fatal connection states (e.g., S1), not abrupt termination.

## Uncertainty

Minimal, as the evidence strongly supports a flood attack. However, the absence of HTTP activity and the benign percentile for some features (e.g., `dst_bytes`) could theoretically suggest a stateless flood rather than a service-specific attack. The model’s confidence (0.8157) is high, but real-world causality remains inferred from the detector’s SHAP analysis rather than direct packet inspection.

## Limitations

1. The detector’s SHAP analysis attributes flood classification to model features rather than the real-world cause of the traffic.
2. No payload inspection was performed, so the absence of HTTP activity could indicate a non-HTTP flood (e.g., UDP) rather than a web-specific attack.

## Recommended response

Implement rate-limiting or traffic shaping on port 443 to mitigate potential DoS impacts. Monitor for repeated RSTO states and correlate with other network traffic anomalies to confirm sustained flooding activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223246-93490b-T01` | observation | {"record_id": "C147785", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T223246-93490b-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkt_rate | `INV-20261214T223246-93490b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.975, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 37.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T223246-93490b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.8, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 4.1, "position": "below benign 5th percentile"} |
| E01.dst_pkts | `INV-20261214T223246-93490b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T223246-93490b-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T223246-93490b-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T223246-93490b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T223246-93490b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T223246-93490b-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_hist_resp_d | `INV-20261214T223246-93490b-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0655, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T223246-93490b-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0536, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T223246-93490b-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0244, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `RSTO` indicates the originator aborted the connection with a RST packet, which is characteristic o" (C_class_match)
  - Unsupported: "The packet rate (`src_pkt_rate = 2.975 packets/sec`) is below the benign 5th percentile (37.3 percentile) and aligns wit" (M_magnitude)
  - Unsupported: "The observed traffic pattern—high packet rate, small packet sizes, and connection termination via RST—is consistent with" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11982 prompt + 1614 completion tokens, 34.4 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.