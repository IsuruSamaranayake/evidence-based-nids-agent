# Incident report: case C057093

- Investigation ID: `INV-20261214T224500-8fbd43` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (reject) is highly atypical for benign flows, occurring in only 0.0004 share of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate (`src_pkt_rate = 1340 packets/sec`) exceeds the 95th percentile of benign flows (95.2 percentile, benign median 11.45 packets/sec) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The low payload bytes per packet (`bytes_per_src_pkt = 44.0`) falls below the 5th percentile of benign flows (3.4 percentile, benign median 71.0 bytes) (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with port scanning techniques (CAPEC-300#p1, ATTACK-T1046#p1), where an adversary sends rapid packets to determine open ports and service states. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.history_flags]
2. The detector’s strong classification (score 0.9974 for probe class) is supported by SHAP analysis, where `conn_state=REJ` and `src_pkt_rate` are key discriminators (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. The benign reference shows `conn_state=REJ` is rare (0.0004 share), but this does not rule out legitimate network management or firewall rejection of malformed packets.
2. While `dst_port=25734` is uncommon in benign flows (0.0 share, E01.class_profile_dst_port), this port could be a legitimate but rarely used service.

## Uncertainty

The assessment relies on the detector’s classification confidence (0.9974) and SHAP feature contributions, but lacks direct evidence of malicious intent (e.g., no evidence of lateral movement or exploitation). The port’s unusualness and high packet rate suggest probe activity, but benign network operations (e.g., firewall testing) could also result in similar traffic patterns. **Confidence: High (95%)**

## Limitations

1. No evidence of post-exploitation activity (e.g., command execution, data exfiltration) to confirm intent beyond port discovery.
2. The detector’s classification is probabilistic (Random Forest), and SHAP values describe model attribution, not real-world causality.

## Recommended response

Monitor for follow-up activity (e.g., repeated probes, credential checks, or lateral movement). Investigate if this port (25734) is known to be vulnerable or unused in the environment. Consider blocking or rate-limiting probes targeting unusual ports.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224500-8fbd43-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224500-8fbd43-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T224500-8fbd43-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224500-8fbd43-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224500-8fbd43-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T224500-8fbd43-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224500-8fbd43-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261214T224500-8fbd43-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T224500-8fbd43-T03` | explanation | {"feature": "src_pkt_rate", "value": 1340.0, "contribution": 0.0436, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14982 prompt + 1432 completion tokens, 34.33 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.