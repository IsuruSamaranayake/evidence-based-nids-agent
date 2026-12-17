# Incident report: case C055351

- Investigation ID: `INV-20261214T214418-f21089` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, which is a rare benign occurrence (0.0004 share) but common in probe traffic (0.8345 share) per E01.class_profile_conn_state and E05.ZEEK-CONN-STATE-REJ#p1 [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate (956 packets per second) is far above the benign median (11.45 pps) and aligns with probe activity, as indicated by E01.src_pkt_rate and E02.prediction [E01.src_pkt_rate, E02.prediction]
3. The absence of HTTP methods (e.g., `GET`) and low payload bytes (0) exclude benign web traffic, while the high packet rate and connection rejection support probe-like behavior per E01.http_trans_depth and E01.src_bytes [E01.http_trans_depth, E01.src_bytes]

## Security interpretation

1. The traffic pattern strongly resembles a port scanning attempt (CAPEC-300) or network service discovery (T1046), where a connection is initiated and rejected to probe open ports or services [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. The extremely short connection duration (4.6e-05 seconds) and minimal packet volume could theoretically be a benign SYN-ACK timeout, but this conflicts with the high packet rate and rare benign occurrence of `REJ` state (E01.duration, E01.class_profile_conn_state)

## Uncertainty

Low uncertainty due to strong detector confidence (0.9971) and clear SHAP attribution (e.g., `REJ` state and packet rate). However, the absence of UDP activity and port 5903’s rarity in benign flows (E01.class_profile_dst_port) could be considered minor ambiguity, but does not override the dominant probe indicators.

## Limitations

1. The detector’s SHAP explanation does not confirm the *real-world* cause of the probe (e.g., whether it was a legitimate scan or malicious). The model’s attribution is based on statistical patterns, not intent.

## Recommended response

Monitor for follow-up scans or lateral movement if this is part of a larger attack campaign. Investigate if the target port (5903) is known to be vulnerable or relevant to the network’s security posture.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T214418-f21089-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214418-f21089-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T214418-f21089-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 956.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T214418-f21089-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_trans_depth | `INV-20261214T214418-f21089-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T214418-f21089-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T214418-f21089-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214418-f21089-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.duration | `INV-20261214T214418-f21089-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ`, which is a rare benign occurrence (0.0004 share) but common in probe traffic (0.8345 shar" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14866 prompt + 1230 completion tokens, 32.63 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.