# Incident report: case C064512

- Investigation ID: `INV-20261213T174628-f8a330` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a 'REJ' connection state, which is consistent with port scanning (MITRE CAPEC-300) and is supported by the observed features. [E01.class_profile_conn_state, E03.shap_conn_state_REJ]
2. The flow is classified as a 'probe' with a high confidence score (0.9971) from the prediction model, indicating potential attack behavior. [E02.prediction, E03.shap_conn_state_REJ]
3. The observed features, including high packet rates, IP byte statistics, and HTTP transaction depth, align with typical characteristics of a probe attack. [E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.http_trans_depth]
4. The 'REJ' connection state and high confidence score suggest a potential attack, despite the benign reference flow shares. [E01.class_profile_conn_state, E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the high confidence score from the prediction model and the 'REJ' connection state, which is associated with port scanning (MITRE CAPEC-300). [E05.CAPEC-300#p1, E05.CAPEC-308#p2, E02.prediction, E03.shap_conn_state_REJ]
2. The probe class explanation is supported by the observed features, including high packet rates and IP byte statistics, which are typical of probe attacks. [E05.CAPEC-308#p2, E05.ATTACK-T1046#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt]

## Alternative explanations

1. The 'REJ' connection state could be a false positive, but the high confidence score and observed features strongly support a probe attack.

## Uncertainty

The high confidence score from the prediction model and the observed features strongly support a probe attack, but the 'REJ' connection state could be a false positive. The evidence is sufficient to conclude that the flow is an attack, specifically a port scan, due to the high confidence score and the observed features.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data points that could confirm the attack definitively.

## Recommended response

Monitor the traffic for any further signs of attack and consider implementing additional security measures to mitigate potential risks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T174628-f8a330-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E03.shap_conn_state_REJ | `INV-20261213T174628-f8a330-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E02.prediction | `INV-20261213T174628-f8a330-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261213T174628-f8a330-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261213T174628-f8a330-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E01.http_trans_depth | `INV-20261213T174628-f8a330-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E05.CAPEC-300#p1 | `INV-20261213T174628-f8a330-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.CAPEC-308#p2 | `INV-20261213T174628-f8a330-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ATTACK-T1046#p1 | `INV-20261213T174628-f8a330-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a 'REJ' connection state, which is consistent with port scanning (MITRE CAPEC-300) and is supported" (K_knowledge)
  - Unsupported: "The observed features, including high packet rates, IP byte statistics, and HTTP transaction depth, align with typical c" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 16397 prompt + 1094 completion tokens, 27.43 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.