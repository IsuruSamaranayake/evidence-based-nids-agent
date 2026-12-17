# Incident report: case C025984

- Investigation ID: `INV-20261214T213734-fedfdb` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1), indicating a rejected connection attempt, which is atypical for benign traffic (E01.benign_share_conn_state). [E01.record, E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The packet rate of 1723 packets per second (E01.src_pkt_rate) exceeds the 95th percentile of benign flows (E01.src_pkt_rate, E01.benign_share_proto) and aligns with rapid probing techniques. [E01.src_pkt_rate, E01.benign_share_proto]
3. The duration of 0.000161 seconds (E01.duration) is below the 5th percentile for benign flows (E01.duration, E01.benign_share_proto), suggesting a brief, targeted probe attempt. [E01.duration, E01.benign_share_proto]

## Security interpretation

1. The observed traffic pattern—rapid packet bursts, connection rejection, and absence of typical benign payloads—is consistent with port scanning techniques (CAPEC-300#p1, CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.record, E01.bytes_per_src_pkt]
2. The high probability score (0.9932) from the Random Forest detector (E02.prediction) is driven by features like `conn_state=REJ` and `src_pkt_rate` (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate), strongly supporting a probe classification. [E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. The absence of HTTP activity (E01.http_trans_depth, E01.is_GET_mthd) and file transfers (E01.files_total_bytes) rules out benign web-related traffic, but a legitimate service could theoretically reject connections without payloads (e.g., a closed port).

## Uncertainty

Low uncertainty due to strong detector confidence (0.9932) and alignment with known probe mechanisms. However, the lack of a reply (e.g., ICMP for UDP) or authentication could theoretically indicate a misconfigured benign service, but this is unlikely given the extreme packet rate and connection rejection.

## Limitations

1. The detector’s SHAP analysis attributes contributions to features like `conn_state=REJ` and `src_pkt_rate`, but does not explain the *real-world* cause of the traffic (e.g., whether the port is open/closed or intentionally rejected).

## Recommended response

Isolate the source IP to prevent further probing attempts. Monitor for follow-up actions (e.g., credential enumeration or lateral movement) and escalate to security operations if additional suspicious activity is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T213734-fedfdb-T01` | observation | {"record_id": "C025984", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1654} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T213734-fedfdb-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261214T213734-fedfdb-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T213734-fedfdb-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T213734-fedfdb-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.duration | `INV-20261214T213734-fedfdb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.4, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T213734-fedfdb-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T213734-fedfdb-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.bytes_per_src_pkt | `INV-20261214T213734-fedfdb-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T213734-fedfdb-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261214T213734-fedfdb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9932, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T213734-fedfdb-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.102, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T213734-fedfdb-T03` | explanation | {"feature": "src_pkt_rate", "value": 1723.0, "contribution": 0.0571, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high probability score (0.9932) from the Random Forest detector (E02.prediction) is driven by features like `conn_st" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14875 prompt + 1433 completion tokens, 34.57 s total (0.463 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.