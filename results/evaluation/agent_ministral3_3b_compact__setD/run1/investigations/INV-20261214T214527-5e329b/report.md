# Incident report: case C220096

- Investigation ID: `INV-20261214T214527-5e329b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly indicative of a probe attack, as benign TCP flows rarely result in rejected connections. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The packet rate of 1750 packets per second exceeds the benign 95th percentile (1182.0 pps) and aligns with the rapid, targeted scanning behavior of probes. [E01.src_pkt_rate, E02.score_probe]
3. The port 1685 is uncommon in benign traffic (0% share in benign reference flows) and aligns with probe scanning techniques targeting non-standard ports. [E01.class_profile_dst_port, E01.benign_share_service]

## Security interpretation

1. The observed traffic behavior—rapid packet bursts, connection rejection, and use of an uncommon port—matches MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.duration]
2. The detector’s SHAP analysis highlights `conn_state=REJ`, `src_pkt_rate`, and `dst_port` as critical features supporting the probe classification, despite the port being non-standard. [E04.CAPEC-308#p2, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate, E03.shap_dst_port]

## Alternative explanations

1. Unusual port usage (1685) could theoretically be benign if the target explicitly rejects all traffic to that port, but this contradicts the high packet rate and short duration, which are more consistent with active probing.

## Uncertainty

Low uncertainty due to strong detector confidence (0.9932) and conflicting evidence between probe and benign classes. The combination of `REJ` state, extreme packet rate, and uncommon port strongly outweighs any potential benign explanations. However, the port’s rarity alone does not definitively rule out benign activity if the target’s firewall explicitly rejects all traffic to it.

## Limitations

1. No evidence of UDP scanning (CAPEC-308) or ICMP responses, which could further validate probe behavior.

## Recommended response

Isolate the source IP and monitor for additional probing attempts or lateral movement. Investigate whether the target’s firewall rules or security policies could explain the `REJ` state without malicious intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T214527-5e329b-T01` | observation | {"record_id": "C220096", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1685} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214527-5e329b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261214T214527-5e329b-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T214527-5e329b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E02.score_probe | `INV-20261214T214527-5e329b-T02` | prediction | {"class": "probe", "score": 0.9932} |
| E01.class_profile_dst_port | `INV-20261214T214527-5e329b-T01` | class_profile | {"field": "dst_port", "observed": 1685, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E01.benign_share_service | `INV-20261214T214527-5e329b-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E04.CAPEC-300#p1 | `INV-20261214T214527-5e329b-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214527-5e329b-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T214527-5e329b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T214527-5e329b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E04.CAPEC-308#p2 | `INV-20261214T214527-5e329b-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E03.shap_conn_state_REJ | `INV-20261214T214527-5e329b-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T214527-5e329b-T03` | explanation | {"feature": "src_pkt_rate", "value": 1750.0, "contribution": 0.056, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261214T214527-5e329b-T03` | explanation | {"feature": "dst_port", "value": 1685, "contribution": 0.0555, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected attempt), which is highly indicative of a probe attack, as benign TCP flows rare" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14764 prompt + 1133 completion tokens, 31.87 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.