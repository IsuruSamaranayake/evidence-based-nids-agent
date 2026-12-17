# Incident report: case C025984

- Investigation ID: `INV-20261214T223751-8cac96` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly indicative of a probe activity where the target explicitly denies the connection attempt. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1723 packets per second far exceeds the benign median of 11.45 packets per second, suggesting a rapid, automated scanning behavior typical of probes. [E01.src_pkt_rate]
3. The connection duration of 0.000161 seconds is below the benign 5th percentile (0.000422 seconds), indicating an abnormally brief interaction consistent with a probe. [E01.duration]
4. The absence of HTTP activity (no `GET` method or file transfers) and the use of an uncommon port (1654) further supports the likelihood of a probe rather than legitimate traffic. [E01.http_trans_depth, E01.is_GET_mthd, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where adversaries use rapid connection attempts to enumerate open ports/services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration, E01.class_profile_conn_state]
2. The Zeek connection state `REJ` (rejected attempt) is characteristic of probes, such as SYN/ACK or UDP-based scanning attempts, where the target explicitly denies the connection. [E05.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.src_pkt_rate]

## Alternative explanations

1. No conflicting evidence suggests benign or non-probe activity; however, the extremely high packet rate and short duration could theoretically be misclassified if the detector’s thresholds were adjusted for edge cases.

## Uncertainty

Low uncertainty due to strong alignment between the traffic characteristics (extremely high packet rate, rejected connection state, and uncommon port) and known probe behaviors. The detector’s high confidence score (0.9932) supports this assessment, though real-world context (e.g., network policies) could influence interpretation.

## Limitations

1. The detector’s prediction relies on probabilistic modeling (Random Forest) and SHAP values, which attribute features to class probability but do not confirm the real-world cause of the traffic. External validation (e.g., manual inspection of logs or network policies) may be needed for full certainty

## Recommended response

Implement immediate mitigation measures, such as rate-limiting or firewall rules to block suspicious port scanning activity. Monitor for follow-up probes or lateral movement attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223751-8cac96-T01` | observation | {"record_id": "C025984", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1654} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T223751-8cac96-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T223751-8cac96-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T223751-8cac96-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.4, "position": "below benign 5th percentile"} |
| E01.http_trans_depth | `INV-20261214T223751-8cac96-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T223751-8cac96-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T223751-8cac96-T01` | class_profile | {"field": "dst_port", "observed": 1654, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T223751-8cac96-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T223751-8cac96-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261214T223751-8cac96-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected attempt), which is highly indicative of a probe activity where the target explic" (C_class_match)
  - Unsupported: "The connection duration of 0.000161 seconds is below the benign 5th percentile (0.000422 seconds), indicating an abnorma" (M_magnitude)
  - Unsupported: "The Zeek connection state `REJ` (rejected attempt) is characteristic of probes, such as SYN/ACK or UDP-based scanning at" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14783 prompt + 1209 completion tokens, 32.38 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.