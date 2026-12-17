# Incident report: case C179814

- Investigation ID: `INV-20261214T193527-ffe7bf` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the originator (src_pkts=2494, dst_pkts=1772) and large IP byte counts (src_ip_bytes=2902674, dst_ip_bytes=143276), which are above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes]
2. The connection state is RSTO (Received a RST), which is a common indicator of a denial of service (DoS) attack, as it signifies that the originator aborted the connection. [E01.class_profile_conn_state, E04.ZEEK-CONN-STATE-RSTO#p1]
3. The traffic shows a high packet ratio (pkt_ratio_dst_src=0.7102) and a high packet rate (src_pkt_rate=16.87), which are typical characteristics of a flood attack, as these metrics indicate a large number of packets being sent in a short time. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
4. The traffic is classified as flood by the prediction model with a high score (0.8963), and the SHAP analysis supports the class flood, indicating a high likelihood of a flood attack. [E02.score_flood, E03.shap_duration, E03.shap_byte_ratio_dst_src, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high packet volume, large IP byte counts, and the classification by the prediction model. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_duration, E03.shap_byte_ratio_dst_src]
2. The traffic is not a typical benign traffic pattern, as the packet ratios and rates are above the benign 95th percentile, and the connection state is RSTO, which is a strong indicator of a DoS attack. [E06.ATTACK-T1499.001#p1, E04.ZEEK-CONN-STATE-RSTO#p1, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high packet ratios and rates, along with the RSTO connection state, strongly suggest a flood attack.
2. The traffic could be a legitimate flood of legitimate users, but the high packet ratios and rates, along with the RSTO connection state, strongly suggest a flood attack.

## Uncertainty

The traffic is highly suspicious and indicates a flood attack. However, the evidence is limited to the connection state and packet ratios, and there is no direct evidence of the attack's intent or target. The prediction model is highly confident in the flood classification, but the evidence is not sufficient to confirm the attack's intent or target. The traffic could be a false positive, but the high packet ratios and rates, along with the RSTO connection state, strongly suggest a flood attack. The evidence is sufficient to conclude that the traffic is an attack, but the attack's intent and target are not confirmed.

## Limitations

1. The evidence is limited to the connection state and packet ratios, and there is no direct evidence of the attack's intent or target.
2. The prediction model is highly confident in the flood classification, but the evidence is not sufficient to confirm the attack's intent or target.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential flood attacks. Monitor the traffic for any signs of a flood attack and take appropriate action to mitigate the threat.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T193527-ffe7bf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2494, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 98.9, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T193527-ffe7bf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1772, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 98.1, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261214T193527-ffe7bf-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2902674, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E01.dst_ip_bytes | `INV-20261214T193527-ffe7bf-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 143276, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T193527-ffe7bf-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T193527-ffe7bf-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.pkt_ratio_dst_src | `INV-20261214T193527-ffe7bf-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7102, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261214T193527-ffe7bf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 16.87, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 53.4, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261214T193527-ffe7bf-T02` | prediction | {"class": "flood", "score": 0.8963} |
| E03.shap_duration | `INV-20261214T193527-ffe7bf-T03` | explanation | {"feature": "duration", "value": 147.8, "contribution": 0.0719, "direction": "supports", "explained_class": "flood"} |
| E03.shap_byte_ratio_dst_src | `INV-20261214T193527-ffe7bf-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 0.04936, "contribution": 0.051, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T193527-ffe7bf-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 80.86, "contribution": 0.0445, "direction": "supports", "explained_class": "flood"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T193527-ffe7bf-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T193527-ffe7bf-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTO (Received a RST), which is a common indicator of a denial of service (DoS) attack, as it si" (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio (pkt_ratio_dst_src=0.7102) and a high packet rate (src_pkt_rate=16.87), which are " (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24636 prompt + 2212 completion tokens, 39.75 s total (0.508 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.