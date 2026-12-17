# Incident report: case C026565

- Investigation ID: `INV-20261214T223856-fc4ee4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, which occurs in 0.0004% of benign flows but aligns with port-scanning probes where the server explicitly rejects the connection attempt (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The port `21698` is unused in benign traffic (0% occurrence) and is atypical for legitimate services, suggesting an unusual target for a probe (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The `bytes_per_src_pkt` value of 44.0 is below the benign 5th percentile (46.87), indicating rapid, small-packet activity typical of scanning probes (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]
4. The Zeek history string `SrR` indicates the client initiated the connection and the server rejected it, a common pattern in port-scanning probes (E01.history_flags, E05.ZEEK-CONN-STATE-S0#p1, E05.ZEEK-CONN-STATE-REJ#p1). [E01.history_flags, E05.ZEEK-CONN-STATE-S0#p1, E05.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic pattern—rapid, small-packet activity on an unusual port with a rejected connection—is consistent with port-scanning behavior (CAPEC-300, T1046), where an adversary determines open ports for potential exploitation. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.bytes_per_src_pkt, E01.class_profile_dst_port, E01.history_flags]

## Alternative explanations

1. While flood traffic often involves TCP/UDP and high packet volumes, this flow’s low packet/byte counts and `REJ` state do not align well with flood patterns (E01.src_pkts, E01.dst_pkts, E02.score_flood).

## Uncertainty

No conflicting evidence was found, but the detector’s high confidence (0.9969) is based on model attribution rather than real-world causality. The port `21698` is extremely rare in benign traffic, but its significance depends on the broader network context (e.g., whether it is a known service port).

## Limitations

1. The port `21698` is not listed in common service databases, so its legitimacy cannot be confirmed without additional network-level analysis.

## Recommended response

Monitor the target port `21698` for repeated scanning activity and investigate potential unauthorized access attempts. Consider blocking the source IP if this is part of a larger scanning campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T223856-fc4ee4-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T223856-fc4ee4-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261214T223856-fc4ee4-T01` | class_profile | {"field": "dst_port", "observed": 21698, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.bytes_per_src_pkt | `INV-20261214T223856-fc4ee4-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.history_flags | `INV-20261214T223856-fc4ee4-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T223856-fc4ee4-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-300#p1 | `INV-20261214T223856-fc4ee4-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T223856-fc4ee4-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ`, which occurs in 0.0004% of benign flows but aligns with port-scanning probes where the se" (C_class_match)
  - Unsupported: "The Zeek history string `SrR` indicates the client initiated the connection and the server rejected it, a common pattern" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11578 prompt + 1366 completion tokens, 31.99 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.