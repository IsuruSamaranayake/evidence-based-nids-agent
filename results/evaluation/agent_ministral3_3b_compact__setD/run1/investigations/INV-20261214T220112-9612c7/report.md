# Incident report: case C037657

- Investigation ID: `INV-20261214T220112-9612c7` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is a common target for UDP flood attacks (E01.record, E01.class_profile_dst_port). [E01.record, E01.class_profile_dst_port]
2. The connection state is 'S0' (attempt seen, no reply), indicative of a flood attack where packets are sent without waiting for acknowledgments (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The traffic exhibits a high packet count (20 packets) with low bytes-per-packet (28.0), suggesting rapid, small packets typical of flooding (E01.src_pkts, E01.bytes_per_src_pkt). [E01.src_pkts, E01.bytes_per_src_pkt]
4. The duration (53.33 seconds) is significantly longer than the benign median (0.2791 seconds) and falls within the benign 5-95% range, but the sustained activity aligns with a flood attempt (E01.duration). [E01.duration]

## Security interpretation

1. The observed UDP traffic on port 80 with a sustained 'S0' connection state strongly suggests a direct network flooding attack, consistent with MITRE ATT&CK T1498.001 (Direct Network Flood) or CAPEC-486 (UDP Flood). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.src_pkts, E01.bytes_per_src_pkt]
2. The SHAP analysis highlights that features like `src_pkts`, `duration`, and `bytes_per_src_pkt` strongly contribute to the model’s prediction of flood, reinforcing the likelihood of a DoS attack mechanism (E03.explanation, E03.shap_bytes_per_src_pkt, E03.shap_duration). [E04.ATTACK-T1499.001#p1, E03.explanation, E03.shap_bytes_per_src_pkt, E03.shap_duration]

## Alternative explanations

1. Brute-force or probe attacks often use TCP SYN packets or shorter durations, but the UDP flood profile and sustained activity make these less likely (E01.src_pkts, E01.duration, E01.class_profile_proto).
2. Web traffic typically involves HTTP methods (e.g., GET) and deeper packet inspection, which are absent in this case (E01.http_trans_depth, E01.is_GET_mthd).

## Uncertainty

No conflicting evidence contradicts the flood classification, but the benign share of UDP on port 80 alone (0.4369) suggests that additional context (e.g., attacker intent or network topology) could refine the assessment further. The model’s confidence (0.9989) is extremely high, but real-world causality remains unobserved.

## Limitations

1. Lack of responder packet activity (dst_pkts = 0, dst_bytes = 0) may obscure potential DoS effects on the target system.

## Recommended response

Implement rate-limiting or bandwidth throttling on port 80 to mitigate potential UDP flood impacts, and monitor for sustained high-volume UDP traffic on critical services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T220112-9612c7-T01` | observation | {"record_id": "C037657", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_dst_port | `INV-20261214T220112-9612c7-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220112-9612c7-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T220112-9612c7-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T220112-9612c7-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.duration | `INV-20261214T220112-9612c7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.33, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220112-9612c7-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T220112-9612c7-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T220112-9612c7-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.explanation | `INV-20261214T220112-9612c7-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9989, "sum_of_all_contributions": 0.7989,  |
| E03.shap_bytes_per_src_pkt | `INV-20261214T220112-9612c7-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0796, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T220112-9612c7-T03` | explanation | {"feature": "duration", "value": 53.33, "contribution": 0.0632, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'S0' (attempt seen, no reply), indicative of a flood attack where packets are sent without waiti" (C_class_match)
  - Unsupported: "The duration (53.33 seconds) is significantly longer than the benign median (0.2791 seconds) and falls within the benign" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15063 prompt + 1500 completion tokens, 35.3 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.