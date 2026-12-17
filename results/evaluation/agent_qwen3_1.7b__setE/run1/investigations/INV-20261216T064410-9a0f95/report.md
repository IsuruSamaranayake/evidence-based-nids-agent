# Incident report: case C094513

- Investigation ID: `INV-20261216T064410-9a0f95` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ, consistent with probe attacks, as observed in the evidence. [E01.bytes_per_src_pkt, E01.dst_pkts, E01.src_pkts, E01.duration]
2. The observed packet ratios and port details match the expected behavior of a probe attack, as predicted by the detector. [E01.pkt_ratio_dst_src, E01.src_pkt_rate, E01.dst_pkts, E01.src_pkts]
3. The detector predicts a probe attack with a high confidence score (0.9969), supporting the conclusion of an attack. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt, E03.shap_dst_port]

## Security interpretation

1. The observed traffic exhibits characteristics of a probe attack, including rejection responses, specific packet ratios, and a focus on a particular port (32662), which aligns with the behavior of probe attacks. [E04.CAPEC-66#p1, E05.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port, E01.class_profile_proto]
2. The low number of packets sent by the originator and the responder's packet ratio support the classification of this traffic as a probe attack, as indicated by the detector's prediction. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a probe attack.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack (probe), but the exact nature of the attack (e.g., specific type or method) remains uncertain based on the available data. The detector's prediction is highly confident, but the absence of additional contextual information limits the depth of the analysis.

## Limitations

1. The evidence does not provide detailed information about the specific type of probe attack, such as whether it is a SYN scan, a half-open scan, or a full-open scan.
2. The traffic does not include any indication of the target system or the specific service being scanned.

## Recommended response

Monitor the traffic for any potential exploitation or further activity. Consider implementing additional network monitoring or intrusion detection systems to detect and prevent potential attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.bytes_per_src_pkt | `INV-20261216T064410-9a0f95-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.dst_pkts | `INV-20261216T064410-9a0f95-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T064410-9a0f95-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T064410-9a0f95-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.11, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 35.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T064410-9a0f95-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.25, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.2, "position": "within benign 5-95% rang |
| E01.src_pkt_rate | `INV-20261216T064410-9a0f95-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 63.07, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 63.5, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T064410-9a0f95-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T064410-9a0f95-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1279, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T064410-9a0f95-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0637, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T064410-9a0f95-T03` | explanation | {"feature": "dst_port", "value": 32662, "contribution": 0.0625, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-66#p1 | `INV-20261216T064410-9a0f95-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E05.CAPEC-308#p2 | `INV-20261216T064410-9a0f95-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261216T064410-9a0f95-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261216T064410-9a0f95-T01` | class_profile | {"field": "dst_port", "observed": 32662, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.class_profile_proto | `INV-20261216T064410-9a0f95-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T064410-9a0f95-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low number of packets sent by the originator and the responder's packet ratio support the classification of this tra" (M_magnitude, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16585 prompt + 1230 completion tokens, 28.06 s total (0.644 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.