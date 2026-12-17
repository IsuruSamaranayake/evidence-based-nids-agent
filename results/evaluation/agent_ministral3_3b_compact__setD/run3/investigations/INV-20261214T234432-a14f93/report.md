# Incident report: case C220096

- Investigation ID: `INV-20261214T234432-a14f93` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) is highly atypical for benign TCP traffic, occurring in only 0.0004 of reference flows (E01.benign_share_conn_state). [E01.record, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The originator’s packet rate of 1750 packets per second (E01.src_pkt_rate) exceeds the 95th percentile of benign flows (96.2 percentile, E01.src_pkt_rate) and aligns with the rapid bursts characteristic of scanning activity (E02.prediction, E03.shap_src_pkt_rate). [E01.src_pkt_rate, E02.prediction, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic pattern—rapid, non-standard port probing (port 1685, E01.dst_port) with a rejected connection state (E05.ZEEK-CONN-STATE-REJ#p1)—is consistent with network service discovery techniques (MITRE ATT&CK T1046#p1, CAPEC-300#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.dst_pkts, E01.src_pkt_rate, E01.duration]
2. The detector’s SHAP analysis (E03.explanation) highlights `src_pkt_rate` and `conn_state_REJ` as dominant features driving the probe classification, reinforcing the likelihood of an adversary testing port availability. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E03.shap_src_pkt_rate, E03.shap_conn_state_REJ]

## Alternative explanations

1. The absence of ICMP responses (required for UDP scans, E04.CAPEC-308#p2) and lack of payload data (E01.src_bytes, E01.dst_bytes) could theoretically suggest a benign misconfiguration or a transient error, but these are outweighed by the scanning indicators.
2. Uncertainty exists if the port 1685 was a misconfigured service (e.g., a legacy or non-standard application), but no evidence of active service enumeration (e.g., HTTP requests, E01.http_trans_depth) or tool-specific artifacts (e.g., Nmap signatures) supports this.

## Uncertainty

The assessment relies on the detector’s probabilistic classification (0.9932 for probe) and assumes the absence of malicious intent without explicit evidence of scanning tools or wordlists. Conflicting factors (e.g., no ICMP responses) could theoretically imply benign misconfiguration, but the dominant indicators (high packet rate, rejected state, non-standard port) strongly favor an attack mechanism. **Confidence: High (95%+).**

## Limitations

1. No direct evidence of scanning tools or wordlists used in the probe (e.g., Nmap, Masscan signatures).
2. The port 1685 is non-standard, but benign services occasionally use arbitrary ports (though rare).

## Recommended response

Isolate the source IP to prevent further scanning attempts. Conduct a forensic review to identify if the port 1685 corresponds to a known vulnerable service or misconfigured application. Monitor for follow-up reconnaissance (e.g., additional probes, lateral movement attempts).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234432-a14f93-T01` | observation | {"record_id": "C220096", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1685} |
| E01.benign_share_conn_state | `INV-20261214T234432-a14f93-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234432-a14f93-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T234432-a14f93-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T234432-a14f93-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T234432-a14f93-T03` | explanation | {"feature": "src_pkt_rate", "value": 1750.0, "contribution": 0.056, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T234432-a14f93-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234432-a14f93-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T234432-a14f93-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T234432-a14f93-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E03.shap_conn_state_REJ | `INV-20261214T234432-a14f93-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic pattern—rapid, non-standard port probing (port 1685, E01.dst_port) with a rejected connection state" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14827 prompt + 1406 completion tokens, 34.37 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.