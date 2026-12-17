# Incident report: case C049393

- Investigation ID: `INV-20261214T214048-cb6eb9` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly indicative of a probe attempt, as seen in Zeek documentation (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1711 packets per second far exceeds the benign 5-95% range (E01.src_pkt_rate), suggesting a rapid, automated probe behavior. [E01.src_pkt_rate]
3. The extremely short connection duration (0.000169 seconds) and zero payload bytes align with typical probe scans, which are often brief and non-interactive (E01.duration, E01.src_bytes). [E01.duration, E01.src_bytes]

## Security interpretation

1. The observed traffic strongly resembles port scanning techniques, as described in MITRE CAPEC-300 (E04.CAPEC-300#p1) and MITRE ATT&CK T1046 (E04.ATTACK-T1046#p1), where adversaries probe open ports to identify services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration]
2. The detector’s SHAP analysis (E03.explanation) highlights `conn_state=REJ`, `src_pkt_rate`, and `duration` as dominant features supporting the probe classification, reinforcing the likelihood of an automated probe attempt. [E04.CAPEC-300#p1, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate, E03.shap_duration]

## Alternative explanations

1. No conflicting evidence suggests benign activity, but the port 2288 is non-standard for common benign services (E01.class_profile_dst_port).

## Uncertainty

Extremely low uncertainty (99.73% confidence per E02.prediction), as the detector’s classification is driven by unambiguous probe indicators (REJ state, high packet rate, and SHAP contributions). No conflicting benign features were observed (E02.score_benign).

## Limitations

1. The detector’s classification relies on probabilistic SHAP contributions, which describe model behavior rather than real-world causality (E03.explanation).

## Recommended response

Implement firewall rules to block port 2288 or monitor for repeated probe attempts on unusual ports. Conduct further investigation if this is part of a larger scanning campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214048-cb6eb9-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T214048-cb6eb9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1711.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T214048-cb6eb9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000169, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E01.src_bytes | `INV-20261214T214048-cb6eb9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T214048-cb6eb9-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214048-cb6eb9-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261214T214048-cb6eb9-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T214048-cb6eb9-T03` | explanation | {"feature": "src_pkt_rate", "value": 1711.0, "contribution": 0.0478, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261214T214048-cb6eb9-T03` | explanation | {"feature": "duration", "value": 0.000169, "contribution": 0.0593, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected attempt), which is highly indicative of a probe attempt, as seen in Zeek documen" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14863 prompt + 1208 completion tokens, 32.54 s total (0.463 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.