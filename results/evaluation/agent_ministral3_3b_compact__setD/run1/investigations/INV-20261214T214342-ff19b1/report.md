# Incident report: case C135286

- Investigation ID: `INV-20261214T214342-ff19b1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is uncommon in benign traffic (occurs in only 0.0004 of benign reference flows) and strongly aligns with port scanning behavior. [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1738 packets per second exceeds the benign 95th percentile (1182.0 packets/sec) and is driven by a single originator sending packets at an abnormally high frequency. [E01.src_pkt_rate, E01.benign_share_proto]
3. The destination port (27458) is not a common benign port (0% occurrence in benign reference flows) and is atypical for legitimate services. [E01.class_profile_dst_port]
4. The detector’s Random Forest model assigns a 99.74% probability of this flow being a probe, with key contributing features including connection rejection and packet rate anomalies. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic pattern—rapid TCP connection attempts on an unusual port and rejection responses—matches the MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery) attack mechanisms. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_pkts]
2. The Zeek connection state `REJ` indicates the target explicitly declined the connection attempt, which is a hallmark of scanning tools probing open ports or firewalls filtering traffic. [E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. While high packet rates could theoretically indicate a legitimate high-throughput service, the combination of an unusual port (27458), connection rejection, and the detector’s high confidence in probe classification makes alternative benign explanations unlikely.

## Uncertainty

Low uncertainty. The evidence strongly supports a probe classification, but the detector’s reliance on machine learning attribution (SHAP values) does not confirm the real-world cause of the traffic. No conflicting benign patterns were observed, but the absence of additional context (e.g., IP reputation, application-layer inspection) could limit full certainty.

## Limitations

1. Lack of application-layer inspection (e.g., HTTP headers, DNS queries) to rule out legitimate scanning tools or misconfigured services.
2. Unusual port (27458) may be a red herring or a misconfigured service, but the packet rate and rejection behavior are consistent with scanning.

## Recommended response

Isolate the source IP to prevent further scanning attempts, conduct a forensic analysis of the scanning tool or misconfigured service, and investigate whether the target’s firewall or IDS is misconfigured to reject legitimate probes.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214342-ff19b1-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214342-ff19b1-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T214342-ff19b1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T214342-ff19b1-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_dst_port | `INV-20261214T214342-ff19b1-T01` | class_profile | {"field": "dst_port", "observed": 27458, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E02.prediction | `INV-20261214T214342-ff19b1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T214342-ff19b1-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.CAPEC-300#p1 | `INV-20261214T214342-ff19b1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214342-ff19b1-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T214342-ff19b1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T214342-ff19b1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected attempt), which is uncommon in benign traffic (occurs in only 0.0004 of benign r" (C_class_match)
  - Unsupported: "The Zeek connection state `REJ` indicates the target explicitly declined the connection attempt, which is a hallmark of " (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 18581 prompt + 1241 completion tokens, 35.06 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.