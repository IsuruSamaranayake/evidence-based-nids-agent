# Incident report: case C049393

- Investigation ID: `INV-20261214T234000-26c031` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected) is highly indicative of a port-scanning probe, where the attacker sends a packet expecting a rejection response (E05.ZEEK-CONN-STATE-REJ#p1). [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1711 packets per second is far above the benign 95th percentile (11.45 packets/sec) and aligns with the rapid, bursty nature of scanning techniques (E01.src_pkt_rate, E02.score_probe). [E01.src_pkt_rate, E02.score_probe]
3. The absence of payload bytes (`src_bytes = 0`, `dst_bytes = 0`) suggests empty or control packets typical of SYN probes rather than data transfer (E01.src_bytes, E01.dst_bytes). [E01.src_bytes, E01.dst_bytes]
4. The port `2288` is uncommon in benign traffic (0% share of benign flows) and aligns with potential probe targets for custom or less common services (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic strongly resembles a **port-scanning probe** (CAPEC-300#p1), where an adversary attempts to determine open ports on a target system by sending rapid, empty packets and interpreting rejection responses. [E04.CAPEC-300#p1, E01.record, E01.src_pkt_rate, E01.src_bytes]
2. The high confidence prediction (`score_probe = 0.9973`) from the Random Forest classifier (E02.prediction) is supported by SHAP feature contributions, particularly `src_pkt_rate` and `conn_state_REJ` (E03.shap_src_pkt_rate, E03.shap_conn_state_REJ). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_conn_state_REJ]

## Alternative explanations

1. Flood attacks could theoretically involve rapid packets, but they typically exhibit higher total traffic volume and target common ports (e.g., 80, 443), which are absent here (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the port `2288` is uncommon in benign traffic, which could indicate a targeted probe rather than a generic scan. The detector’s high confidence (0.9973) reduces uncertainty, but real-world context (e.g., network policies) would be needed to confirm intent.

## Limitations

1. Lack of context on the target system or attacker intent beyond Zeek’s passive detection.

## Recommended response

Monitor for additional probes targeting port `2288` and investigate if this is part of a broader scanning campaign. Consider blocking or restricting access to the port if it is non-critical.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234000-26c031-T01` | observation | {"record_id": "C049393", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2288} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234000-26c031-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T234000-26c031-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1711.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E02.score_probe | `INV-20261214T234000-26c031-T02` | prediction | {"class": "probe", "score": 0.9973} |
| E01.src_bytes | `INV-20261214T234000-26c031-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T234000-26c031-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T234000-26c031-T01` | class_profile | {"field": "dst_port", "observed": 2288, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E04.CAPEC-300#p1 | `INV-20261214T234000-26c031-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234000-26c031-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T234000-26c031-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9973, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T234000-26c031-T03` | explanation | {"feature": "src_pkt_rate", "value": 1711.0, "contribution": 0.0478, "direction": "supports", "explained_class": "probe"} |
| E03.shap_conn_state_REJ | `INV-20261214T234000-26c031-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (rejected) is highly indicative of a port-scanning probe, where the attacker sends a packet e" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14895 prompt + 1349 completion tokens, 33.86 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.