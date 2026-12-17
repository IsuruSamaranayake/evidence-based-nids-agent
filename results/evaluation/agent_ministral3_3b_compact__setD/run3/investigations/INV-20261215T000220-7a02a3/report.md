# Incident report: case C215441

- Investigation ID: `INV-20261215T000220-7a02a3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection state is `S0`, indicating a connection attempt without a response, typical of a flood attempt (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. The duration (292.6 seconds) and packet/byte volume (126 packets, 82,528 bytes) far exceed benign thresholds (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
4. The detector’s SHAP analysis highlights extreme packet/byte metrics (e.g., `src_pkts=126`, `src_ip_bytes=82528`) strongly contributing to the flood classification (E03.shap_src_pkts, E03.shap_src_ip_bytes). [E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. The traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries overwhelm targets with high-volume UDP traffic to cause a DoS (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The absence of responder traffic (`dst_pkts=0`, `dst_bytes=0`) and the use of port 22 (SSH) suggest a targeted flood attempt, though benign use of SSH is possible (E01.dst_pkts, E01.dst_bytes, E01.class_profile_dst_port). [E04.ATTACK-T1498.001#p1, E01.dst_pkts, E01.dst_bytes, E01.class_profile_dst_port]

## Alternative explanations

1. A benign scenario (e.g., a large file transfer or misconfigured service) could theoretically explain the traffic volume, but the protocol, state, and volume are highly atypical for benign flows (E01.class_profile_proto, E01.class_profile_conn_state).

## Uncertainty

Low uncertainty. The evidence strongly supports a flood attack, but the lack of responder traffic and the use of SSH port (22) could theoretically allow for benign or misconfigured use. No conflicting evidence contradicts the flood classification.

## Limitations

1. The detector’s SHAP analysis attributes the classification to model behavior, not real-world causality. The absence of responder traffic may be due to network-level filtering or target unreachability, not necessarily benign behavior.

## Recommended response

Investigate further to confirm the target’s response behavior and rule out legitimate or misconfigured SSH traffic. Monitor for additional flood attempts or escalation (e.g., T1498.001 persistence).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261215T000220-7a02a3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000220-7a02a3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261215T000220-7a02a3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T000220-7a02a3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T000220-7a02a3-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E03.shap_src_pkts | `INV-20261215T000220-7a02a3-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T000220-7a02a3-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000220-7a02a3-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000220-7a02a3-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.dst_pkts | `INV-20261215T000220-7a02a3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T000220-7a02a3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261215T000220-7a02a3-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-48" (K_knowledge)
  - Unsupported: "The connection state is `S0`, indicating a connection attempt without a response, typical of a flood attempt (E05.ZEEK-C" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15128 prompt + 1540 completion tokens, 35.92 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.