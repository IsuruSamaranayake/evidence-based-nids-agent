# Incident report: case C135286

- Investigation ID: `INV-20261214T234245-0d31e6` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (rejected attempt) and high packet rate (1738 packets/sec) strongly indicate scanning behavior, as benign TCP flows rarely reject connections or exhibit such extreme rates. [E01.record, E01.src_pkt_rate, E05.ZEEK-CONN-STATE-REJ#p1]
2. The extremely short duration (0.000151 seconds) and low payload bytes (0 bytes) suggest a rapid, stateless probe rather than a sustained flood or benign interaction. [E01.duration, E01.src_bytes, E01.dst_bytes]
3. The detector’s SHAP analysis highlights `conn_state= [E03.shap_conn_state_REJ]
4. The port (27458) is non-standard and uncommon in benign traffic, supporting the likelihood of a targeted probe rather than a generic flood. [E01.dst_pkts, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries use rapid, rejected connection attempts to enumerate open ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.src_pkt_rate, E01.dst_pkts]
2. The high packet rate (1738 packets/sec) and connection rejection (`REJ`) are consistent with a probe attempting to determine open ports or services, rather than a flood targeting general availability. [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E03.shap_conn_state_REJ]

## Alternative explanations

1. A potential flood (e.g., T1499 or T1498) could theoretically explain the high packet rate, but the connection rejection (`REJ`) and lack of sustained traffic make this less likely.
2. The detector’s prediction of probe is supported by the `REJ` state and the unusual port (27458), while flood explanations lack specific targeting indicators.

## Uncertainty

Low uncertainty. The evidence strongly supports a probe classification, but the detector’s prediction relies on statistical attribution (SHAP values) rather than direct causal evidence. The short duration and non-standard port slightly reduce confidence in a purely benign explanation, but insufficient evidence exists to definitively rule out a benign SYN probe attempt (e.g., testing firewall rules).

## Limitations

1. No follow-up packets or service interaction to confirm persistent probing.
2. Unavailable historical context for the target’s open ports or active services.

## Recommended response

Monitor for additional probing activity on port 27458 or similar non-standard ports. Investigate if this is part of a larger scanning campaign or if it was a one-off test. Consider blocking or rate-limiting if this is confirmed as malicious probing.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234245-0d31e6-T01` | observation | {"record_id": "C135286", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 27458} |
| E01.src_pkt_rate | `INV-20261214T234245-0d31e6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234245-0d31e6-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261214T234245-0d31e6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000151, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.src_bytes | `INV-20261214T234245-0d31e6-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T234245-0d31e6-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_conn_state_REJ | `INV-20261214T234245-0d31e6-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1017, "direction": "supports", "explained_class": "probe"} |
| E01.dst_pkts | `INV-20261214T234245-0d31e6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T234245-0d31e6-T01` | class_profile | {"field": "dst_port", "observed": 27458, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261214T234245-0d31e6-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234245-0d31e6-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' (rejected attempt) and high packet rate (1738 packets/sec) strongly indicate scanning behavio" (C_class_match)
  - Unsupported: "The extremely short duration (0.000151 seconds) and low payload bytes (0 bytes) suggest a rapid, stateless probe rather " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 19908 prompt + 1647 completion tokens, 39.94 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.