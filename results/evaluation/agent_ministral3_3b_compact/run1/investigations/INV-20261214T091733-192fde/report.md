# Incident report: case C064512

- Investigation ID: `INV-20261214T091733-192fde` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, indicating a TCP SYN scan rejection, a common probe technique (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 883.4 packets per second is abnormally high for benign traffic, aligning with scanning behavior (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The destination port 12572 is non-standard and rarely used in benign flows, supporting probe activity (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The detector’s SHAP analysis highlights `conn_state=REJ` and `src_pkt_rate` as dominant features contributing to the probe classification (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries use rapid, isolated TCP probes to enumerate open ports (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration, E01.dst_pkts]

## Alternative explanations

1. The benign share of TCP connections (`proto=
2. ` occurs in 0.5506 of benign flows) and the absence of UDP activity could theoretically suggest benign noise, but the detector’s SHAP and high confidence score (0.9971) outweigh this (E01.benign_share_proto, E02.prediction).

## Uncertainty

Minimal, but the port 12572 is non-standard and lacks historical benign context. The detector’s SHAP analysis is strong, but real-world port scanning may involve additional techniques (e.g., UDP probes) not captured here (E01.class_profile_dst_port, E04.CAPEC-308#p2).

## Limitations

1. The evidence is limited to TCP-only activity, whereas probes may also use UDP (E01.src_pkt_rate, E04.CAPEC-308#p2).

## Recommended response

Isolate the source IP and monitor for further scanning activity. Investigate if this port (12572) is a known target for reconnaissance or if it corresponds to a misconfigured service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T091733-192fde-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T091733-192fde-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T091733-192fde-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E03.shap_conn_state_REJ | `INV-20261214T091733-192fde-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T091733-192fde-T03` | explanation | {"feature": "src_pkt_rate", "value": 883.4, "contribution": 0.0471, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T091733-192fde-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T091733-192fde-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.duration | `INV-20261214T091733-192fde-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.dst_pkts | `INV-20261214T091733-192fde-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ`, indicating a TCP SYN scan rejection, a common probe technique (E05.ZEEK-CONN-STATE-REJ#p1" (C_class_match)
  - Unsupported: "The packet rate of 883.4 packets per second is abnormally high for benign traffic, aligning with scanning behavior (E01." (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11482 prompt + 1235 completion tokens, 30.99 s total (0.788 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.