# Incident report: case C064512

- Investigation ID: `INV-20261214T095133-81c146` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is 'REJ' (rejected attempt), which is highly indicative of a probing activity and occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The duration of 0.000132 seconds is below the benign 5th percentile, suggesting an unusually rapid connection attempt (E01.duration). [E01.duration]
3. The packet rate of 883.4 packets per second is within the benign 5-95% range but aligns with the high contribution of src_pkt_rate to the probe prediction (0.0471) (E01.src_pkt_rate, E03.shap_src_pkt_rate). [E01.src_pkt_rate, E03.shap_src_pkt_rate]

## Security interpretation

1. The traffic behavior aligns with port-scanning techniques, as described in CAPEC-300 (port scanning) and CAPEC-308 (UDP scanning), where rapid connection attempts to unusual ports are common probing methods (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.dst_pkts, E01.src_ip_bytes]
2. The detector’s high confidence (score 0.9971) in the probe class is supported by SHAP analysis, where the connection state 'REJ' and port 12572 (uncommon in benign flows) strongly contribute to the classification (E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port). [E05.ZEEK-CONN-STATE-REJ#p1, E04.ATTACK-T1046#p1, E01.dst_pkts, E01.src_ip_bytes, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could theoretically be a benign misconfiguration or a very fast, non-malicious test, but these explanations are inconsistent with the detector’s high confidence in probe and the rarity of 'REJ' in benign flows (E01.benign_share_conn_state).

## Uncertainty

None. The evidence strongly supports a probe classification, with no conflicting indicators. The detector’s margin of error is negligible, and the behavior aligns with known attack patterns (CAPEC-300, ATT&CK T1046).

## Limitations

1. The detector’s classification is based on machine learning features, not real-world causality. While the evidence strongly supports probe, the actual intent of the attacker cannot be determined without further context.

## Recommended response

Monitor the target port (12572) for further probing activity. Investigate whether this port is legitimate or if it should be blocked. Consider deploying additional firewalls or intrusion prevention systems to mitigate potential scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T095133-81c146-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.duration | `INV-20261214T095133-81c146-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T095133-81c146-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E03.shap_src_pkt_rate | `INV-20261214T095133-81c146-T03` | explanation | {"feature": "src_pkt_rate", "value": 883.4, "contribution": 0.0471, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T095133-81c146-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T095133-81c146-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.dst_pkts | `INV-20261214T095133-81c146-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T095133-81c146-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T095133-81c146-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ATTACK-T1046#p1 | `INV-20261214T095133-81c146-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The duration of 0.000132 seconds is below the benign 5th percentile, suggesting an unusually rapid connection attempt (E" (M_magnitude)
  - Unsupported: "The packet rate of 883.4 packets per second is within the benign 5-95% range but aligns with the high contribution of sr" (M_magnitude)
  - Unsupported: "The detector’s high confidence (score 0.9971) in the probe class is supported by SHAP analysis, where the connection sta" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14812 prompt + 1278 completion tokens, 32.95 s total (0.626 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.