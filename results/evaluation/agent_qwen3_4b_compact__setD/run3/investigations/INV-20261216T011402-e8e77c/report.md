# Incident report: case C183165

- Investigation ID: `INV-20261216T011402-e8e77c` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C183165 exhibits UDP protocol with destination port 22 and connection state S0 (no reply) as evidenced by E01.record, E05.ZEEK-CONN-STATE-S0#p1, and E01.class_profile_dst_port [E01.record, E05.ZEEK-CONN-STATE-S0#p1, E01.class_profile_dst_port]
2. The flow has 79,000 source bytes over 286.7 seconds (above benign 95th percentile) as evidenced by E01.src_bytes and E01.duration [E01.src_bytes, E01.duration]

## Security interpretation

1. This matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) where high-volume UDP traffic without replies overwhelms targets, supported by E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, and E03.shap_duration [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E03.shap_duration]

## Alternative explanations

1. No alternative explanations found; all other classes (bruteforce, probe, web) have negligible scores (E02.score_bruteforce, E02.score_probe, E02.score_web)

## Uncertainty

No conflicting evidence; all features align with flood mechanism (E03.shap_src_pkts, E03.shap_src_ip_bytes, E03.shap_dst_port). Confidence: high (99.6% model score).

## Limitations

1. No direct HTTP traffic observed (E01.http_trans_depth = 0)

## Recommended response

Block UDP port 22 traffic to prevent DoS

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T011402-e8e77c-T01` | observation | {"record_id": "C183165", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T011402-e8e77c-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_dst_port | `INV-20261216T011402-e8e77c-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E01.src_bytes | `INV-20261216T011402-e8e77c-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T011402-e8e77c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T011402-e8e77c-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T011402-e8e77c-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_duration | `INV-20261216T011402-e8e77c-T03` | explanation | {"feature": "duration", "value": 286.7, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19772 prompt + 3842 completion tokens, 65.12 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.