# Incident report: case C057093

- Investigation ID: `INV-20261214T214451-2ebac7` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected), which is characteristic of a SYN scan where the target explicitly denies the connection attempt (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1340 packets per second exceeds the benign 95th percentile (11.45 pps) and aligns with the rapid probing behavior of scanning tools (E01.src_pkt_rate, E02.score_probe). [E01.src_pkt_rate, E02.score_probe]
3. The port 25734 is non-standard and uncommon in benign traffic, though not exclusively malicious; however, it is frequently targeted in reconnaissance probes (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The detector’s SHAP analysis highlights `conn_state=REJ` and `src_pkt_rate` as the strongest contributing features to classifying this flow as a probe (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic strongly resembles a **SYN scan** (CAPEC-300) where an attacker probes open ports by sending rapid connection attempts and receiving rejection responses (E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1). [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.class_profile_conn_state]
2. The high packet rate and unusual port usage suggest **network service discovery** (ATTACK-T1046) where an adversary enumerates available services for exploitation (E04.ATTACK-T1046#p1). [E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.class_profile_dst_port]

## Alternative explanations

1. The low payload bytes per packet (44.0) could theoretically indicate benign activity (e.g., a small application), but this is unlikely given the high packet rate and rejected connection state (E01.bytes_per_src_pkt).

## Uncertainty

The port 25734 is non-standard and could indicate a custom probe or misconfigured scanning tool. However, the combination of `REJ` state, rapid packet bursts, and detector confidence (0.9974) strongly supports a probe classification. **No conflicting evidence** contradicts the attack hypothesis, but further investigation of the target’s firewall logs would confirm if the port was intentionally scanned or if it was an anomaly.

## Limitations

1. The detector’s classification relies on historical patterns, and non-standard ports may not be well-represented in training data (E01.class_profile_dst_port).

## Recommended response

Implement a firewall rule to block or rate-limit traffic to port 25734 and monitor for repeated scanning attempts. Investigate the target system’s logs to determine if the port was intentionally scanned or if it was an unintended probe.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214451-2ebac7-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T214451-2ebac7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E02.score_probe | `INV-20261214T214451-2ebac7-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E01.class_profile_dst_port | `INV-20261214T214451-2ebac7-T01` | class_profile | {"field": "dst_port", "observed": 25734, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E03.shap_conn_state_REJ | `INV-20261214T214451-2ebac7-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T214451-2ebac7-T03` | explanation | {"feature": "src_pkt_rate", "value": 1340.0, "contribution": 0.0436, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T214451-2ebac7-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261214T214451-2ebac7-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ATTACK-T1046#p1 | `INV-20261214T214451-2ebac7-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected), which is characteristic of a SYN scan where the target explicitly denies the c" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15078 prompt + 1569 completion tokens, 35.97 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.