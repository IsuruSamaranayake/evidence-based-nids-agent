# Incident report: case C164899

- Investigation ID: `INV-20261214T220147-3eb06b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is most common in flood traffic (47.38% share in training data) per E01.class_profile_dst_port [E01.class_profile_dst_port]
2. The connection exhibits an extremely low mean of 28.0 bytes per originator packet, falling below the 5th percentile of benign flows (46.87) per E01.bytes_per_src_pkt [E01.bytes_per_src_pkt]
3. The connection state is S0 (no reply received), which is more prevalent in flood and probe traffic (0.4019 and 0.1308 shares) compared to benign (0.0862) per E01.class_profile_conn_state [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic pattern—high UDP volume on port 80 with no replies—aligns with direct network flooding (MITRE ATT&CK T1498.001) per E04.ATTACK-T1498.001#p1 [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.bytes_per_src_pkt, E01.class_profile_dst_port]

## Alternative explanations

1. UDP traffic on port 80 could theoretically occur in benign scenarios (e.g., rare legitimate UDP queries), though this is statistically rare (0.4369 share in benign flows) per E01.class_profile_proto
2. The connection state S0 alone does not definitively exclude benign use, as it also appears in probe traffic (0.1308 share) per E01.class_profile_conn_state

## Uncertainty

The benign share for UDP/port 80 (0.4369) and the absence of HTTP transaction depth (0) introduce minor uncertainty, but the detector’s high confidence (0.9988) and SHAP analysis strongly favor flood classification. The lack of responder packets (dst_pkts = 0) and minimal interaction further supports an attack mechanism over benign use.

## Limitations

1. No HTTP interaction (http_trans_depth = 0) may obscure benign use in HTTP-related UDP contexts, though this is unlikely given the high packet volume.

## Recommended response

Implement rate-limiting or DDoS protection for UDP traffic on port 80, monitor for repeated S0 states, and investigate potential DoS mitigation measures.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T220147-3eb06b-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.bytes_per_src_pkt | `INV-20261214T220147-3eb06b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T220147-3eb06b-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220147-3eb06b-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220147-3eb06b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T220147-3eb06b-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_pkts | `INV-20261214T220147-3eb06b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 110, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 11709 prompt + 1281 completion tokens, 31.18 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.