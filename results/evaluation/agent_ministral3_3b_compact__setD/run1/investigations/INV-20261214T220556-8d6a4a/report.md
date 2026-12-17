# Incident report: case C135062

- Investigation ID: `INV-20261214T220556-8d6a4a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is common in UDP flood attacks (E01.class_profile_dst_port, E04.CAPEC-486#p1). [E01.class_profile_dst_port, E04.CAPEC-486#p1]
2. The connection state is `S0`, indicating a connection attempt without a response, typical of a flood attack where packets are sent without expecting replies (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-S0#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-S0#p1]
3. The number of source packets (282) exceeds the 95th percentile for benign flows (E01.src_pkts), and the low bytes-per-source-packet ratio (28.0) is below the 5th percentile, suggesting fragmented or small packets typical in flooding (E01.src_pkts, E01.bytes_per_src_pkt). [E01.src_pkts, E01.bytes_per_src_pkt]
4. The detector’s SHAP analysis strongly associates this traffic with the flood class, with key contributions from `src_pkts`, `duration`, and `bytes_per_src_pkt` (E03.shap_src_pkts, E03.shap_duration, E03.shap_bytes_per_src_pkt). [E03.shap_src_pkts, E03.shap_duration, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to consume bandwidth and cause a denial-of-service (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.bytes_per_src_pkt, E01.duration]
2. The lack of HTTP transaction depth (`http_trans_depth=0`) and absence of responder packets (`dst_pkts=0`) suggests the attack targets bandwidth exhaustion rather than legitimate service interaction (E01.http_trans_depth, E01.dst_pkts). [E04.CAPEC-486#p1, E01.http_trans_depth, E01.dst_pkts]

## Alternative explanations

1. Probe activity could theoretically use UDP and port 80, but probes typically involve more interactive steps (e.g., SYN packets, replies) or shorter connection durations, which are not observed here (E01.duration, E02.score_probe).

## Uncertainty

No conflicting evidence exists, but the absence of responder packets (`dst_pkts=0`) and the benign metrics for HTTP-related fields (`http_trans_depth=0`, `is_GET_mthd=0`) slightly reduce confidence in a probe-like behavior. The model’s high confidence (0.9988) in flood classification is robust, but real-world validation would require additional context (e.g., network topology, attacker intent).

## Limitations

1. No responder packets (`dst_pkts=0`) may obscure potential interaction patterns in other contexts.

## Recommended response

Isolate the source IP to prevent further flooding, monitor for sustained high-volume UDP traffic, and investigate if this aligns with known attack patterns (e.g., DDoS campaigns).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T220556-8d6a4a-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E04.CAPEC-486#p1 | `INV-20261214T220556-8d6a4a-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.benign_share_conn_state | `INV-20261214T220556-8d6a4a-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220556-8d6a4a-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T220556-8d6a4a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 282, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T220556-8d6a4a-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_src_pkts | `INV-20261214T220556-8d6a4a-T03` | explanation | {"feature": "src_pkts", "value": 282, "contribution": 0.0614, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T220556-8d6a4a-T03` | explanation | {"feature": "duration", "value": 125.0, "contribution": 0.0618, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T220556-8d6a4a-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0851, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220556-8d6a4a-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261214T220556-8d6a4a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 125.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T220556-8d6a4a-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T220556-8d6a4a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `S0`, indicating a connection attempt without a response, typical of a flood attack where packet" (C_class_match)
  - Unsupported: "The number of source packets (282) exceeds the 95th percentile for benign flows (E01.src_pkts), and the low bytes-per-so" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14985 prompt + 1443 completion tokens, 34.55 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.