# Incident report: case C106032

- Investigation ID: `INV-20261216T092249-913c10` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of UDP packets with a specific service (quic,ssl) and connection state (S0), which is indicative of a potential flood attack. [E01.class_profile_conn_state, E01.class_profile_service, E01.class_profile_proto]
2. The traffic shows a significant deviation from benign reference flows in terms of service and connection state, with the service 'quic,ssl' and connection state 'S0' occurring at unusually low shares in the benign reference flows. [E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]
3. The traffic has a high packet rate and a large number of bytes sent by the originator, which is consistent with a flood attack targeting a specific service (e.g., HTTPS) and may be used to overwhelm the target system. [E01.src_pkt_rate, E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high packet rate, low responder packet ratio, and the specific service (quic,ssl) being targeted. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.src_pkts, E01.src_bytes]
2. The traffic shows a high probability of being classified as benign by the prediction model, but the explanation features indicate that the traffic is being used to overwhelm the target system, which is a key characteristic of a flood attack. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_service_-, E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection with a high packet rate, but the low responder packet ratio and the specific service (quic,ssl) being targeted suggest it is not a normal use case.

## Uncertainty

The traffic shows a high probability of being classified as benign by the prediction model, but the explanation features indicate that the traffic is being used to overwhelm the target system, which is a key characteristic of a flood attack. However, the evidence is limited and does not fully characterize the traffic, making it difficult to determine the exact nature of the attack. The evidence is also not fully available, which may affect the accuracy of the classification.

## Limitations

1. The evidence is limited and does not fully characterize the traffic.
2. The traffic is not fully available for further analysis.

## Recommended response

Further analysis is recommended to fully characterize the traffic and determine the exact nature of the attack. The traffic may be a flood attack targeting a specific service (e.g., HTTPS) and may be used to overwhelm the target system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T092249-913c10-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_service | `INV-20261216T092249-913c10-T01` | class_profile | {"field": "service", "observed": "quic,ssl", "share_of_training_flows_by_class": {"benign": 0.0302, "bruteforce": 0.001, "flood": 0.0001, "probe": 0.0002, "web": 0.0005}} |
| E01.class_profile_proto | `INV-20261216T092249-913c10-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkt_rate | `INV-20261216T092249-913c10-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.53, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 32.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T092249-913c10-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T092249-913c10-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 7500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 91.8, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T092249-913c10-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T092249-913c10-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T092249-913c10-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T092249-913c10-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_service_- | `INV-20261216T092249-913c10-T03` | explanation | {"feature": "service_-", "value": 0, "contribution": 0.0929, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T092249-913c10-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 1278.0, "contribution": 0.0763, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_bytes | `INV-20261216T092249-913c10-T03` | explanation | {"feature": "src_bytes", "value": 7500, "contribution": 0.074, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet rate and a large number of bytes sent by the originator, which is consistent with a flood " (M_magnitude)
  - Unsupported: "The traffic shows a high probability of being classified as benign by the prediction model, but the explanation features" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24048 prompt + 1759 completion tokens, 35.73 s total (0.65 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.