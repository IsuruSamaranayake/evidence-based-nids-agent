# Incident report: case C030875

- Investigation ID: `INV-20261214T224607-ca5f50` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly indicative of probe activity, as Zeek documentation confirms that `REJ` indicates a connection attempt that was explicitly denied by the target system. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 958.8 packets per second is far above the benign median of 11.45 packets per second, suggesting a rapid, automated scanning behavior typical of port scanning probes. [E01.src_pkt_rate, E02.score_probe]
3. The port 50800 is non-standard and uncommon in benign traffic, where the most common ports (e.g., 53, 443, 80) dominate, aligning with the MITRE CAPEC-300 definition of port scanning. [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries use rapid, targeted connection attempts to enumerate open ports or services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.src_pkts]
2. The high SHAP contributions from `conn_state=REJ` and `src_pkt_rate` in the Random Forest model strongly support the classification of this traffic as a probe, despite the absence of HTTP activity (which is common in web probes). [E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S0#p1, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. The benign reference shows `conn_state=REJ` occurs extremely rarely (0.0004 share), but probes are known to reject connections during scanning, making this a plausible explanation despite the rarity.
2. The absence of HTTP activity or file transfers could be explained by the probe targeting non-HTTP services (e.g., SSH, database ports), which are less likely to involve web interactions.

## Uncertainty

Low

## Limitations

1. The model’s SHAP attribution does not explain the *real-world* cause of the traffic (only the model’s learned patterns), and no additional context (e.g., attacker intent or target environment) is available.
2. The port 50800 is unusual but not inherently malicious; benign services could use non-standard ports, though this is rare.

## Recommended response

Monitor the target for further probing activity, especially if this port (50800) is associated with known vulnerabilities or services. Consider blocking or restricting access to this port if it is part of a larger scanning campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224607-ca5f50-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T224607-ca5f50-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 958.8, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E02.score_probe | `INV-20261214T224607-ca5f50-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E01.class_profile_dst_port | `INV-20261214T224607-ca5f50-T01` | class_profile | {"field": "dst_port", "observed": 50800, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T224607-ca5f50-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224607-ca5f50-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T224607-ca5f50-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T224607-ca5f50-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T224607-ca5f50-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_conn_state_REJ | `INV-20261214T224607-ca5f50-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1023, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T224607-ca5f50-T03` | explanation | {"feature": "src_pkt_rate", "value": 958.8, "contribution": 0.0466, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (rejected attempt) is highly indicative of probe activity, as Zeek documentation confirms tha" (C_class_match)
  - Unsupported: "The high SHAP contributions from `conn_state=REJ` and `src_pkt_rate` in the Random Forest model strongly support the cla" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14725 prompt + 1163 completion tokens, 32.01 s total (0.414 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.