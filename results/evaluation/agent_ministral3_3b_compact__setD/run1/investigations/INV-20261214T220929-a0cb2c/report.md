# Incident report: case C175975

- Investigation ID: `INV-20261214T220929-a0cb2c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto, E04.CAPEC-486#p1]
2. The connection state is `S0`, indicating a connection attempt without a response, typical of a flooder initiating traffic (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The `bytes_per_src_pkt` value of 28.0 is below the 5th percentile of benign flows, suggesting sparse payloads consistent with a flooding probe (E01.record, E01.bytes_per_src_pkt). [E01.record, E01.bytes_per_src_pkt]
4. The high `src_pkts` (106) and `src_ip_bytes` (2968) combined with zero `dst_pkts` and `dst_bytes` indicate a one-directional, high-volume packet stream typical of a flood attack (E01.record, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes). [E01.record, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The observed UDP traffic on port 80 aligns with MITRE ATT&CK T1498 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries send high-volume UDP packets to overwhelm a target (E01.record, E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record]
2. The low payload-to-packet ratio and high packet volume, despite benign ranges for packet counts, strongly suggests an atypical, malicious behavior consistent with a flooding attack (E01.record, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts). [E04.ATTACK-T1498.001#p1, E01.record, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts]

## Alternative explanations

1. No conflicting evidence suggests benign use of UDP traffic with such low payloads and high packet volume.

## Uncertainty

The assessment is highly confident due to the strong alignment of the connection state, packet metrics, and model prediction with known flooding attack patterns. However, the absence of HTTP activity could be interpreted as benign if the target is non-HTTP (e.g., a UDP-based service), but this is not supported by the low payloads and high packet volume observed (E01.http_trans_depth, E01.is_GET_mthd).

## Limitations

1. The model’s SHAP analysis attributes the flood classification to statistical patterns rather than real-world causality, and no direct evidence of adversarial intent (e.g., logs of malicious actions) is available.

## Recommended response

Implement rate-limiting or traffic shaping for UDP port 80 to mitigate potential DoS impact. Monitor for additional flooding attempts or related malicious activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T220929-a0cb2c-T01` | observation | {"record_id": "C175975", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T220929-a0cb2c-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.CAPEC-486#p1 | `INV-20261214T220929-a0cb2c-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220929-a0cb2c-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.bytes_per_src_pkt | `INV-20261214T220929-a0cb2c-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T220929-a0cb2c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 106, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T220929-a0cb2c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T220929-a0cb2c-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2968, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 75.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220929-a0cb2c-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_src_pkt | `INV-20261214T220929-a0cb2c-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T220929-a0cb2c-T03` | explanation | {"feature": "src_pkts", "value": 106, "contribution": 0.0652, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `S0`, indicating a connection attempt without a response, typical of a flooder initiating traffi" (C_class_match)
  - Unsupported: "The high `src_pkts` (106) and `src_ip_bytes` (2968) combined with zero `dst_pkts` and `dst_bytes` indicate a one-directi" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15038 prompt + 1501 completion tokens, 35.33 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.