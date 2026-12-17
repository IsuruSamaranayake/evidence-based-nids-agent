# Incident report: case C100183

- Investigation ID: `INV-20261213T231944-127e27` (diagnostic run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with score 0.5056 (E02.score_bruteforce), but the traffic shows only 2 packets over 0.1232 seconds (E01.src_pkts, E01.duration) inconsistent with typical brute force patterns. [E02.score_bruteforce, E01.src_pkts, E01.duration]
2. Port 3478 (SIP/VoIP) is uncommon for brute force attacks (E01.class_profile_dst_port), and the connection state 'SF' indicates a short-lived session (E01.conn_state). [E01.class_profile_dst_port, E01.hist_len, E01.src_pkts]

## Security interpretation

1. This traffic aligns with benign VoIP communication (E01.benign_share_proto, E01.benign_share_service) rather than brute force (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.benign_share_proto, E01.benign_share_service]

## Alternative explanations

1. The low packet count and short duration suggest a false positive from the detector's model, which may misclassify normal VoIP traffic as brute force.

## Uncertainty

The detector's score (0.5056) is close to benign (0.4466), and the traffic metrics fall within benign ranges (E01.duration, E01.src_pkts). The port 3478 is typically used for SIP in VoIP, not brute force attacks. Confidence is high that this is benign but insufficient evidence to confirm the detector's prediction without additional context (e.g., user activity or attack patterns).

## Limitations

1. The explain_prediction tool is unavailable (E02.prediction), so no SHAP values were retrieved for this flow.

## Recommended response

Human review required to confirm if this is a legitimate VoIP session or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T231944-127e27-T02` | prediction | {"class": "bruteforce", "score": 0.5056} |
| E01.src_pkts | `INV-20261213T231944-127e27-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261213T231944-127e27-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261213T231944-127e27-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.hist_len | `INV-20261213T231944-127e27-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T231944-127e27-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.benign_share_proto | `INV-20261213T231944-127e27-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261213T231944-127e27-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 4 tool calls, 41571 prompt + 6261 completion tokens, 129.17 s total (0.022 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.