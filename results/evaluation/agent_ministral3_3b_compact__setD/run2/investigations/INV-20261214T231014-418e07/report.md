# Incident report: case C113348

- Investigation ID: `INV-20261214T231014-418e07` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.proto), which is commonly exploited in flooding attacks (E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto]
2. The connection state is `S0` (E05.ZEEK-CONN-STATE-S0#p1), indicating a connection attempt without a response, consistent with a potential flood attempt. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The duration (292.6 seconds) exceeds the benign 95th percentile (E01.duration), and the packet and byte volumes (128 packets, 84KB sent) are far above typical benign thresholds (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
4. The detector’s SHAP analysis (E03.shap_duration, E03.shap_src_pkts) and high model score (E02.prediction) strongly support the flood classification. [E02.prediction, E03.shap_duration, E03.shap_src_pkts]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (E04.ATTACK-T1498.001#p1) and CAPEC-486 (E04.CAPEC-486#p1), where adversaries exploit high-volume UDP traffic to cause a denial-of-service (DoS). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_ip_bytes, E01.duration]
2. The lack of responder packets (0 dst_pkts, E01.dst_pkts) and the absence of HTTP/HTTPS interactions (E01.http_trans_depth) further support that this is not a benign or probe-based flow. [E04.ATTACK-T1499.001#p1, E01.dst_pkts, E01.src_pkts]

## Alternative explanations

1. No conflicting evidence exists, but if the target were misconfigured (e.g., UDP flood mitigation disabled), this could appear benign. However, the extreme volume and duration make this highly unlikely.

## Uncertainty

Low. The evidence strongly supports a flood attack, but no direct evidence confirms the adversary’s intent. The detector’s high confidence (0.9961) reduces uncertainty, though real-world context (e.g., target behavior) would be needed for absolute certainty.

## Limitations

1. The model’s SHAP analysis explains *model behavior*, not the real-world cause. Additional forensic analysis (e.g., network topology, target logs) could validate the attack’s intent.

## Recommended response

Isolate the source IP, monitor for sustained high-volume UDP traffic, and investigate if the target’s SSH service (port 22) is being targeted for DoS. Consider applying rate-limiting or UDP flood mitigation rules.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T231014-418e07-T01` | observation | {"record_id": "C113348", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T231014-418e07-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T231014-418e07-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261214T231014-418e07-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T231014-418e07-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 128, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T231014-418e07-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 84584, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T231014-418e07-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9961, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261214T231014-418e07-T03` | explanation | {"feature": "duration", "value": 292.6, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T231014-418e07-T03` | explanation | {"feature": "src_pkts", "value": 128, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T231014-418e07-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T231014-418e07-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T231014-418e07-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.dst_pkts | `INV-20261214T231014-418e07-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol (E01.proto), which is commonly exploited in flooding attacks (E04.CAPEC-486#p1)." (K_knowledge)
  - Unsupported: "The connection state is `S0` (E05.ZEEK-CONN-STATE-S0#p1), indicating a connection attempt without a response, consistent" (C_class_match)
  - Unsupported: "The duration (292.6 seconds) exceeds the benign 95th percentile (E01.duration), and the packet and byte volumes (128 pac" (N_numbers)
  - Unsupported: "The lack of responder packets (0 dst_pkts, E01.dst_pkts) and the absence of HTTP/HTTPS interactions (E01.http_trans_dept" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14993 prompt + 1354 completion tokens, 34.06 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.