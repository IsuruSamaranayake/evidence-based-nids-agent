# Incident report: case C100183

- Investigation ID: `INV-20261214T094720-1e5246` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is less common for credential guessing compared to TCP/TLS (E01.class_profile_proto). [E01.record, E01.benign_share_proto, E01.class_profile_proto]
2. The connection duration (0.1232 seconds, E01.duration) and packet counts (2 packets each, E01.src_pkts, E01.dst_pkts) are consistent with a single benign exchange rather than a prolonged brute-force attempt. [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The connection state `SF` (E01.record, E05.ZEEK-CONN-STATE-SF#p1) is typically benign but could theoretically occur in credential guessing if the server responds to a single packet. [E05.ZEEK-CONN-STATE-SF#p1, E01.record]
2. The model’s prediction of 'bruteforce' (E02.prediction) is driven by features like `hist_resp_d` (E03.shap_hist_resp_d) and low byte counts, which are not definitive for an attack. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E02.prediction, E03.shap_hist_resp_d]

## Alternative explanations

1. The traffic could represent a benign UDP-based service exchange (e.g., STUN, DNS) rather than an attack.
2. The model’s SHAP analysis assumes a server response, but the low byte counts and lack of HTTP activity suggest a non-interactive exchange.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the model flags `bruteforce` (E02.prediction), the traffic’s UDP-only nature, minimal packet counts, and benign `conn_state=SF` (E01.record, E05.ZEEK-CONN-STATE-SF#p1) suggest a benign scenario. Missing evidence includes no HTTP activity (E01.http_trans_depth) or payload inspection, and the model’s reliance on `hist_resp_d` (E03.shap_hist_resp_d) is not supported by the observed data.

## Limitations

1. The model’s prediction relies on probabilistic SHAP contributions (E03.shap_bytes_per_dst_pkt, E03.shap_conn_state_SF) that do not definitively confirm an attack.
2. No evidence of credential guessing payloads or repeated attempts (e.g., T1110.001, E04.ATTACK-T1110.001#p1).

## Recommended response

Conduct manual inspection of the connection context (e.g., service name, destination IP) to determine if this is a benign UDP exchange or a misclassified event. If the service is known to use UDP for credential exchange (e.g., legacy protocols), further investigation may be warranted.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T094720-1e5246-T01` | observation | {"record_id": "C100183", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T094720-1e5246-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261214T094720-1e5246-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T094720-1e5246-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T094720-1e5246-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T094720-1e5246-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094720-1e5246-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T094720-1e5246-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T094720-1e5246-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E02.prediction | `INV-20261214T094720-1e5246-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5056, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261214T094720-1e5246-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0321, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `SF` (E01.record, E05.ZEEK-CONN-STATE-SF#p1) is typically benign but could theoretically occur in c" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20110 prompt + 1684 completion tokens, 39.77 s total (0.654 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.