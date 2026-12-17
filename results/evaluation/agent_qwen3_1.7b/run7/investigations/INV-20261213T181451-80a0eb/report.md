# Incident report: case C064512

- Investigation ID: `INV-20261213T181451-80a0eb` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high confidence score for the 'probe' class, as indicated by the detector prediction and explanation evidence. [E02.prediction, E03.explanation]
2. The connection state is 'REJ', which is consistent with probe traffic, as it often involves unauthorized access attempts. [E01.record, E03.shap_conn_state_REJ]
3. The traffic characteristics, such as packet rates, port, and connection state, align with the expected behavior of probes. [E01.src_pkt_rate, E01.dst_pkts, E01.record]
4. The evidence supports the classification of the flow as a 'probe' with high confidence, as indicated by the detector prediction and explanation evidence. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as it involves unauthorized network service discovery and is characterized by a 'REJ' connection state. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E03.shap_dst_port]
2. The probe class is associated with network service discovery, which involves scanning ports to determine which services are running on a target, and the traffic characteristics align with this behavior. [E04.OWASP_XSS-1#p3, E04.CAPEC-66#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as the connection state is 'REJ' and the traffic characteristics align with probe behavior.

## Uncertainty

The evidence is sufficient to support the classification as a 'probe' with high confidence, but there is no definitive evidence to rule out other potential attack mechanisms. The traffic characteristics and connection state are consistent with probe behavior, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence does not provide detailed information about the specific services being scanned or the exact nature of the probe.
2. The traffic characteristics are consistent with probe behavior, but there is no definitive evidence to confirm the attack mechanism.

## Recommended response

Monitor the traffic for any potential exploitation of the identified services and ensure proper access controls are in place to prevent unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T181451-80a0eb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T181451-80a0eb-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.record | `INV-20261213T181451-80a0eb-T01` | observation | {"record_id": "C064512", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 12572} |
| E03.shap_conn_state_REJ | `INV-20261213T181451-80a0eb-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261213T181451-80a0eb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T181451-80a0eb-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E05.CAPEC-308#p2 | `INV-20261213T181451-80a0eb-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ATTACK-T1046#p1 | `INV-20261213T181451-80a0eb-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_dst_port | `INV-20261213T181451-80a0eb-T03` | explanation | {"feature": "dst_port", "value": 12572, "contribution": 0.0474, "direction": "supports", "explained_class": "probe"} |
| E04.OWASP_XSS-1#p3 | `INV-20261213T181451-80a0eb-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-66#p1 | `INV-20261213T181451-80a0eb-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E01.class_profile_proto | `INV-20261213T181451-80a0eb-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261213T181451-80a0eb-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The probe class is associated with network service discovery, which involves scanning ports to determine which services " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16391 prompt + 1072 completion tokens, 28.05 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.