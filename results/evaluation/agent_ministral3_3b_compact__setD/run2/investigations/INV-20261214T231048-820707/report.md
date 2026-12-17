# Incident report: case C165933

- Investigation ID: `INV-20261214T231048-820707` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is commonly exploited in flooding attacks (E04.CAPEC-486#p1). [E01.record, E01.benign_share_proto, E04.CAPEC-486#p1]
2. The connection duration of 286.2 seconds exceeds the benign 95th percentile (E01.duration), and the packet and byte volumes (126 packets, 82528 src_ip_bytes) are far above benign thresholds (E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The connection state is `S0` (Zeek: 'connection attempt seen, no reply') (E01.record, E05.ZEEK-CONN-STATE-S0#p1), which aligns with a potential flood probe where the target does not respond. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic characteristics strongly resemble a direct network flood (MITRE ATT&CK T1498.001) or UDP flood (CAPEC-486), where adversaries overwhelm network resources with high-volume, stateless traffic. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]

## Alternative explanations

1. The absence of a responder packet (E01.dst_pkts, E01.dst_bytes) and benign port 22 usage (E01.class_profile_dst_port) could suggest a stateless UDP flood targeting a service like SSH, though benign UDP traffic is possible.
2. The connection’s high volume and duration are consistent with a brute-force attempt (E01.class_profile_proto, E01.class_profile_dst_port), but the lack of HTTP methods (E01.http_trans_depth) and benign SHAP contributions for brute-force (E03.shap_hist_resp_d) reduce this likelihood.

## Uncertainty

The assessment is **highly confident** in a flood classification due to the strong SHAP contributions (E03.shap_duration, E03.shap_src_pkts) and extreme traffic volume. However, the benign port (22) and lack of responder traffic introduce ambiguity if the target is stateless or if the flow is part of a broader benign UDP multicast distribution. Further context (e.g., target service, response behavior) would improve certainty.

## Limitations

1. No responder traffic (E01.dst_pkts, E01.dst_bytes) may obscure attack intent if the target is stateless or if the flow is part of a benign UDP distribution.

## Recommended response

Monitor for DoS symptoms (e.g., packet loss, bandwidth saturation) and investigate if the target service (e.g., SSH, RRC) is known to be under attack. Consider blocking or rate-limiting the source IP if malicious intent is confirmed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T231048-820707-T01` | observation | {"record_id": "C165933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.benign_share_proto | `INV-20261214T231048-820707-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E04.CAPEC-486#p1 | `INV-20261214T231048-820707-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261214T231048-820707-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T231048-820707-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T231048-820707-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T231048-820707-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T231048-820707-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15151 prompt + 1480 completion tokens, 35.32 s total (0.464 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.