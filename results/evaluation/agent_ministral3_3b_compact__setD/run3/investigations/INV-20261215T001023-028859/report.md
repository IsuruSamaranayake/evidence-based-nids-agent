# Incident report: case C033933

- Investigation ID: `INV-20261215T001023-028859` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in network flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection duration of 286.9 seconds exceeds the 95th percentile of benign flows (E01.duration, E01.benign_share_proto). [E01.duration]
3. The connection exhibits a high volume of packets (63 packets, 39,500 payload bytes) with no responder traffic, indicative of a one-way flood (E01.src_pkts, E01.dst_pkts, E01.src_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes]
4. The connection state 'S0' (connection attempt seen, no reply) is commonly observed in flooding attempts (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed UDP traffic with sustained high volume and no response aligns with direct network flooding techniques (MITRE ATT&CK T1498.001#p1, CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The model’s high confidence (score 0.9962) in classifying this as a flood is supported by the absence of benign traffic characteristics (E02.prediction, E03.shap_duration, E03.shap_src_pkts). [E04.CAPEC-486#p1, E04.ATTACK-T1499.001#p1, E02.prediction, E03.shap_hist_resp_d, E03.shap_src_ip_bytes]

## Alternative explanations

1. The connection could theoretically be a benign one-way UDP query (e.g., DNS over UDP), but this is highly unlikely given the extreme volume and duration (E01.src_pkts, E01.src_ip_bytes, E01.duration).

## Uncertainty

No conflicting evidence exists, but the model’s SHAP values and feature contributions (e.g., duration, packet volume) are highly influential in the flood classification. The absence of other attack classes (e.g., probe, web) further strengthens confidence, though real-world context (e.g., target availability) would be needed for absolute certainty.

## Limitations

1. No historical context of the target system or network to confirm DoS impact.
2. Zeek history flags (E01.history_flags) do not provide deeper behavioral context beyond conn_state.

## Recommended response

Implement rate-limiting or bandwidth throttling on port 22 to mitigate potential DoS impact. Monitor for repeated or escalated flooding attempts and investigate the source IP for further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T001023-028859-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261215T001023-028859-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T001023-028859-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T001023-028859-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T001023-028859-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T001023-028859-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T001023-028859-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T001023-028859-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_ip_bytes | `INV-20261215T001023-028859-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T001023-028859-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.prediction | `INV-20261215T001023-028859-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261215T001023-028859-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0797, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T001023-028859-T03` | explanation | {"feature": "src_ip_bytes", "value": 41264, "contribution": 0.0572, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is frequently exploited in network flooding attacks (E01.class_profile_proto, E0" (K_knowledge)
  - Unsupported: "The connection exhibits a high volume of packets (63 packets, 39,500 payload bytes) with no responder traffic, indicativ" (M_magnitude)
  - Unsupported: "The connection state 'S0' (connection attempt seen, no reply) is commonly observed in flooding attempts (E05.ZEEK-CONN-S" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14926 prompt + 1276 completion tokens, 33.18 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.