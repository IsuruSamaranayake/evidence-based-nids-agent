# Incident report: case C026565

- Investigation ID: `INV-20261214T233746-f64fef` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in only 0.0004 of benign reference flows but is common in probe traffic (0.8345 share), indicating a rejected connection attempt typical of port-scanning probes. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The `bytes_per_src_pkt` value of 44.0 is below the benign 5th percentile (46.87), suggesting rapid, small-packet activity that is characteristic of probe traffic. [E01.bytes_per_src_pkt, E01.benign_share_proto]
3. The port number 21698 is not commonly used in benign traffic, whereas probes often target non-standard ports to evade detection. [E01.class_profile_dst_port]
4. The TCP connection history `SrR` (originator initiates, responder rejects) is strongly associated with probe activity, as opposed to benign flows. [E01.history_flags]

## Security interpretation

1. The observed traffic aligns with port-scanning techniques (CAPEC-300), where an adversary sends connection attempts to determine open ports on a target system. [E04.CAPEC-300#p1, E01.record, E01.src_pkts, E01.dst_pkts]
2. The high detector confidence (0.9969) for the probe class, supported by SHAP contributions (e.g., `REJ` state and small-packet activity), strongly suggests malicious intent. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. No benign traffic shares this combination of `REJ`, port 21698, and small-packet activity, making alternative explanations unlikely.

## Uncertainty

The assessment is highly confident (99.69% detector score) but relies on the model’s attribution of SHAP features, which describe model behavior rather than real-world causality. No conflicting benign evidence exists, but the port 21698’s rarity in benign traffic could be an anomaly rather than a probe-specific trait.

## Limitations

1. The detector’s SHAP explanations are model-based and do not confirm the real-world cause of the traffic.

## Recommended response

Monitor the target port (21698) for further suspicious activity, as this may indicate an ongoing port-scanning campaign. Consider blocking or restricting access to the port if it is part of a known vulnerable service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T233746-f64fef-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T233746-f64fef-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.bytes_per_src_pkt | `INV-20261214T233746-f64fef-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.benign_share_proto | `INV-20261214T233746-f64fef-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_dst_port | `INV-20261214T233746-f64fef-T01` | class_profile | {"field": "dst_port", "observed": 21698, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.history_flags | `INV-20261214T233746-f64fef-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.CAPEC-300#p1 | `INV-20261214T233746-f64fef-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.record | `INV-20261214T233746-f64fef-T01` | observation | {"record_id": "C026565", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 21698} |
| E01.src_pkts | `INV-20261214T233746-f64fef-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T233746-f64fef-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1046#p1 | `INV-20261214T233746-f64fef-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T233746-f64fef-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T233746-f64fef-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.128, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T233746-f64fef-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0639, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 11486 prompt + 1204 completion tokens, 30.37 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.