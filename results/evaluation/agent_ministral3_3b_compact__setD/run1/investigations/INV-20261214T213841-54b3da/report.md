# Incident report: case C026565

- Investigation ID: `INV-20261214T213841-54b3da` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1), indicating a rejected connection attempt, which is characteristic of port scanning probes. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The low payload bytes per source packet (44.0, E01.bytes_per_src_pkt) aligns with scanning probes, where minimal payloads are typical for connection attempts. [E01.bytes_per_src_pkt]
3. The detector’s high confidence score (0.9969, E02.prediction) is driven by the combination of `conn_state=REJ` and low payload metrics, supporting a probe classification. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The traffic behavior is consistent with port scanning (CAPEC-300#p1, ATTACK-T1046#p1), where an adversary sends connection requests and observes rejection responses to determine open ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.bytes_per_src_pkt, E02.prediction]

## Alternative explanations

1. The port (21698, E01.dst_port) is atypical for common probe targets (E01.class_profile_dst_port), which may reduce confidence in the classification if this port is not historically scanned in the training data.
2. Lack of ICMP evidence (E04.CAPEC-308#p2) could indicate a TCP-based probe, but UDP probes often rely on ICMP responses, which are absent here.

## Uncertainty

The assessment is highly confident (0.9969 score) but is weakened by the port’s rarity (E01.class_profile_dst_port) and the absence of ICMP evidence for UDP probes. Further validation is needed if this port is not part of the detector’s training distribution.

## Limitations

1. The detector’s probe classification assumes typical ports and ICMP responses, which may not apply universally. The absence of HTTP activity (E01.http_trans_depth) and file transfers (E01.files_total_bytes) supports probe classification but does not rule out other scanning techniques entirely.

## Recommended response

Monitor the port (21698) for repeated scanning activity and investigate if it aligns with known scanning patterns in the network context. Consider cross-referencing with firewall logs or other security tools to confirm the port’s legitimacy or malicious intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T213841-54b3da-T01` | observation | {"record_id": "C026565", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 21698} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T213841-54b3da-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.bytes_per_src_pkt | `INV-20261214T213841-54b3da-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T213841-54b3da-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T213841-54b3da-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.128, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T213841-54b3da-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0639, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T213841-54b3da-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T213841-54b3da-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1), indicating a rejected connection attempt, which " (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11405 prompt + 1093 completion tokens, 29.24 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.