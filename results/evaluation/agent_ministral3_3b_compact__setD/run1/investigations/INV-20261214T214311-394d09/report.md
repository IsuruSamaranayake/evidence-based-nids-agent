# Incident report: case C126307

- Investigation ID: `INV-20261214T214311-394d09` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly indicative of a probe activity as per Zeek documentation (E05.ZEEK-CONN-STATE-REJ#p1) and aligns with MITRE CAPEC-300 (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E04.CAPEC-300#p1]
2. The packet rate of 1523 packets per second exceeds the benign 95th percentile (E01.src_pkt_rate) by a significant margin, suggesting automated, rapid scanning behavior. [E01.src_pkt_rate]
3. The connection duration (0.000313 seconds) is below the benign 5th percentile (E01.duration), consistent with brief, targeted probe attempts. [E01.duration]

## Security interpretation

1. The observed traffic pattern strongly resembles port scanning, as described in MITRE CAPEC-300 (E04.CAPEC-300#p1) and MITRE ATT&CK T1046 (E04.ATTACK-T1046#p1), where adversaries probe open ports to identify targets. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration, E01.record]

## Alternative explanations

1. No evidence contradicts the probe classification, but the port (2880) is non-standard and could theoretically be part of a benign service if misconfigured.

## Uncertainty

The assessment is highly confident (detector score 0.9948) due to strong, unambiguous evidence (REJ state, extreme packet rate, and short duration). However, the port number (2880) is atypical and could warrant further investigation if this is part of a broader scanning campaign.

## Limitations

1. The detector’s SHAP analysis (E03.explanation) attributes the classification to model features, not the real-world cause of the traffic. No additional context (e.g., IP reputation, historical patterns) is available.

## Recommended response

Isolate the source IP temporarily to prevent further scanning attempts. Conduct a deeper analysis of the target port (2880) to determine if it is legitimate or part of an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214311-394d09-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.CAPEC-300#p1 | `INV-20261214T214311-394d09-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.src_pkt_rate | `INV-20261214T214311-394d09-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T214311-394d09-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000313, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.9, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1046#p1 | `INV-20261214T214311-394d09-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.record | `INV-20261214T214311-394d09-T01` | observation | {"record_id": "C126307", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2880} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14866 prompt + 1122 completion tokens, 31.76 s total (0.444 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.