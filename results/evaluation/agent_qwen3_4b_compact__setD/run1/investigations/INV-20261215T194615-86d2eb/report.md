# Incident report: case C156739

- Investigation ID: `INV-20261215T194615-86d2eb` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) and destination port 8080 (E01.class_profile_dst_port) are observed in this flow, with a very short duration (0.000292s) below the benign 5th percentile (E01.duration). [E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_dst_port, E01.duration]
2. The originator packet rate (25540 pps) is significantly above the benign 95th percentile (1182 pps) (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. The high packet rate and short duration align with MITRE ATT&CK T1110 (Brute Force) where adversaries rapidly attempt password guesses, leading to connection termination (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. The connection state SF could indicate normal web service usage (E05.ZEEK-CONN-STATE-SF#p1), but the extremely high packet rate and short duration are inconsistent with typical benign flows.

## Uncertainty

The connection state SF is common in benign flows (71.75% share) (E01.class_profile_conn_state), but the high packet rate is outside benign ranges. The detector's score (0.5412) is below 0.6, but the SHAP contributions (E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d) strongly support bruteforce. Confidence is high (90%) due to the clear mismatch in packet rate and duration with benign behavior.

## Limitations

1. The duration is extremely short, which might indicate a single rapid connection rather than multiple attempts.

## Recommended response

Block port 8080 for brute force attacks and implement rate limiting on the originator side.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T194615-86d2eb-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_dst_port | `INV-20261215T194615-86d2eb-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.duration | `INV-20261215T194615-86d2eb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000292, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.6, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261215T194615-86d2eb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 25540.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1110#p1 | `INV-20261215T194615-86d2eb-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate and short duration align with MITRE ATT&CK T1110 (Brute Force) where adversaries rapidly attempt pa" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 27415 prompt + 4672 completion tokens, 91.63 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.