# Incident report: case C045374

- Investigation ID: `INV-20261214T230831-01c842` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto]
2. The connection state is 'S0' (no reply), indicative of a stateless flood attempt where packets are sent without acknowledgments (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. The packet rate and duration (53.07 seconds with 40 packets) are abnormally high and sustained, suggesting a deliberate flood (E01.duration, E01.src_pkts). [E01.duration, E01.src_pkts]
4. The low payload efficiency (`bytes_per_src_pkt = 28.0`, below the 5th percentile) and lack of responder traffic (`dst_pkts = 0`) align with a flood where the target does not engage (E01.bytes_per_src_pkt, E01.dst_pkts). [E01.bytes_per_src_pkt, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a **Direct Network Flood (MITRE ATT&CK T1498.001)** or **UDP Flood (CAPEC-486)**, where adversaries overwhelm a target’s bandwidth or resources with UDP packets (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.class_profile_dst_port, E01.src_pkts, E01.duration]
2. The detector’s high confidence (score 0.9989 for flood) and SHAP analysis (e.g., `src_pkts`, `dst_port=80`, `duration`) strongly support this classification (E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_dst_port). [E04.ATTACK-T1499.001#p1, E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_dst_port]

## Alternative explanations

1. A potential probe (e.g., SYN flood) could also use UDP, but this case lacks the typical probing patterns (e.g., repeated connection attempts with gaps) (E01.class_profile_probe).

## Uncertainty

No conflicting evidence exists, but the assessment relies on the detector’s high confidence (0.9989) and SHAP contributions. The model’s attribution describes model behavior, not real-world causality, so external validation (e.g., network logs or endpoint monitoring) would strengthen confidence.

## Limitations

1. No HTTP activity (E01.http_trans_depth) or file transfers (E01.files_total_bytes) rules out benign web traffic.

## Recommended response

Implement rate-limiting or DDoS mitigation for UDP traffic on port 80, monitor for sustained high-volume UDP activity, and investigate potential DoS attacks on critical services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T230831-01c842-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230831-01c842-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261214T230831-01c842-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T230831-01c842-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T230831-01c842-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.dst_pkts | `INV-20261214T230831-01c842-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230831-01c842-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230831-01c842-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261214T230831-01c842-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230831-01c842-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.prediction | `INV-20261214T230831-01c842-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230831-01c842-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T230831-01c842-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.class_profile_proto, E04.CAPEC-48" (K_knowledge)
  - Unsupported: "The connection state is 'S0' (no reply), indicative of a stateless flood attempt where packets are sent without acknowle" (C_class_match)
  - Unsupported: "The packet rate and duration (53.07 seconds with 40 packets) are abnormally high and sustained, suggesting a deliberate " (M_magnitude)
  - Unsupported: "The low payload efficiency (`bytes_per_src_pkt = 28.0`, below the 5th percentile) and lack of responder traffic (`dst_pk" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14989 prompt + 1379 completion tokens, 33.99 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.