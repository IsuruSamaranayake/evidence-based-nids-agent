# Incident report: case C163795

- Investigation ID: `INV-20261214T095535-2a153b` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol and DNS service, which aligns with E01.record and E01.benign_share_proto (0.4369) and E01.benign_share_service (0.3994) in benign reference flows. [E01.record, E01.benign_share_proto, E01.benign_share_service]
2. The connection state 'SF' (established and terminated) is consistent with normal DNS queries, as documented in E05.ZEEK-CONN-STATE-SF#p1, and does not indicate an ongoing or rejected connection. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The packet rate (303.0 packets per second) is extremely high but falls within the benign 5-95% range (0.1212–1182.0) per E01.src_pkt_rate, and the duration (0.0023s) is also within benign bounds (0.000422–225.4s) per E01.duration. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. The traffic does not exhibit characteristics of brute-force attacks (e.g., repeated credential guessing) as described in E04.ATTACK-T1110#p1 and E04.ATTACK-T1110.001#p1, since it lacks authentication service interactions or repeated login attempts. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The detector’s prediction of 'bruteforce' (score 0.7214) is driven by high packet rate and low connection duration, but these features alone do not necessarily indicate malicious intent, as benign DNS queries can also exhibit extreme rates in rare cases. [E04.ATTACK-T1110#p1, E02.prediction, E03.shap_src_pkt_rate]

## Alternative explanations

1. The detector’s SHAP analysis (E03.explanation) suggests high confidence in 'bruteforce' due to features like src_pkt_rate (303.0), but this could also reflect a legitimate but unusually fast DNS query (e.g., a bulk DNS resolution for a service update).

## Uncertainty

The decision is uncertain due to conflicting evidence: while the traffic aligns with benign DNS usage (E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state), the detector’s prediction leans heavily on extreme packet rate (E03.shap_src_pkt_rate), which could be benign or malicious. Additional context (e.g., authentication service interactions) is missing to confirm intent.

## Limitations

1. The detector’s explanation does not account for the possibility of benign high-rate DNS queries (e.g., bulk lookups). The absence of HTTP status errors or login attempts (E01.http_status_error, E01.files_total_bytes) further weakens the attack classification.

## Recommended response

Monitor the connection for additional traffic patterns (e.g., repeated queries to the same DNS resolver) or correlate with other network segments to determine if this is a one-off benign event or part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T095535-2a153b-T01` | observation | {"record_id": "C163795", "proto": "udp", "service": "dns", "conn_state": "SF", "history": "Dd", "dst_port": 53} |
| E01.benign_share_proto | `INV-20261214T095535-2a153b-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T095535-2a153b-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T095535-2a153b-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T095535-2a153b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 303.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 85.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T095535-2a153b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.0023, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 7.8, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T095535-2a153b-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T095535-2a153b-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.src_pkts | `INV-20261214T095535-2a153b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T095535-2a153b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T095535-2a153b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 53, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 34.9, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T095535-2a153b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T095535-2a153b-T03` | explanation | {"feature": "src_pkt_rate", "value": 303.0, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate (303.0 packets per second) is extremely high but falls within the benign 5-95% range (0.1212–1182.0) per" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15046 prompt + 1305 completion tokens, 33.28 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.