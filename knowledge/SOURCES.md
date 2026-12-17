# Knowledge collection: sources

Built by `src/build_knowledge.py`. Passages are verbatim text from the sources below (inline citation markers and markup removed), split into chunks of at most ~120 words. Zeek field-definition passages are the verbatim '##' comments of Conn::Info, prefixed with the field name (e.g. 'Zeek conn_state S0:') so that they can be retrieved by state name.

| Source | Licence | Retrieved | SHA-256 (first 16) |
|---|---|---|---|
| [MITRE ATT&CK Enterprise (STIX 2.1)](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json) | ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | 2026-12-11 | `539a843a7b53ed97` |
| [MITRE CAPEC (STIX 2.1)](https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json) | CAPEC Terms of Use (https://capec.mitre.org/about/termsofuse.html) | 2026-12-11 | `ee6244f48259c196` |
| [Zeek source documentation: Conn::Info (base/protocols/conn/main.zeek)](https://raw.githubusercontent.com/zeek/zeek/master/scripts/base/protocols/conn/main.zeek) | BSD-style licence (https://github.com/zeek/zeek/blob/master/COPYING) | 2026-12-11 | `57f7cbf1ad770064` |
| [OWASP SQL Injection Prevention Cheat Sheet](https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md) | CC BY-SA 4.0 | 2026-12-11 | `6c377eef95804d03` |
| [OWASP Cross Site Scripting Prevention Cheat Sheet](https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.md) | CC BY-SA 4.0 | 2026-12-11 | `674f064ba5d56c28` |

Documents: 53; passages: 115.

| Document | Title | Related class | Passages |
|---|---|---|---|
| ATTACK-T1046 | MITRE ATT&CK T1046: Network Service Discovery | probe | 3 |
| ATTACK-T1110 | MITRE ATT&CK T1110: Brute Force | bruteforce | 3 |
| ATTACK-T1110.001 | MITRE ATT&CK T1110.001: Password Guessing | bruteforce | 6 |
| ATTACK-T1110.003 | MITRE ATT&CK T1110.003: Password Spraying | bruteforce | 5 |
| ATTACK-T1190 | MITRE ATT&CK T1190: Exploit Public-Facing Application | web | 5 |
| ATTACK-T1498 | MITRE ATT&CK T1498: Network Denial of Service | flood | 4 |
| ATTACK-T1498.001 | MITRE ATT&CK T1498.001: Direct Network Flood | flood | 3 |
| ATTACK-T1498.002 | MITRE ATT&CK T1498.002: Reflection Amplification | flood | 4 |
| ATTACK-T1499 | MITRE ATT&CK T1499: Endpoint Denial of Service | flood | 7 |
| ATTACK-T1499.001 | MITRE ATT&CK T1499.001: OS Exhaustion Flood | flood | 3 |
| ATTACK-T1499.002 | MITRE ATT&CK T1499.002: Service Exhaustion Flood | flood | 3 |
| ATTACK-T1499.003 | MITRE ATT&CK T1499.003: Application Exhaustion Flood | flood | 1 |
| ATTACK-T1595 | MITRE ATT&CK T1595: Active Scanning | probe | 2 |
| ATTACK-T1595.001 | MITRE ATT&CK T1595.001: Scanning IP Blocks | probe | 2 |
| ATTACK-T1595.002 | MITRE ATT&CK T1595.002: Vulnerability Scanning | probe | 2 |
| ATTACK-T1595.003 | MITRE ATT&CK T1595.003: Wordlist Scanning | web | 3 |
| CAPEC-112 | MITRE CAPEC-112: Brute Force | bruteforce | 3 |
| CAPEC-125 | MITRE CAPEC-125: Flooding | flood | 2 |
| CAPEC-16 | MITRE CAPEC-16: Dictionary-based Password Attack | bruteforce | 1 |
| CAPEC-169 | MITRE CAPEC-169: Footprinting | probe | 3 |
| CAPEC-287 | MITRE CAPEC-287: TCP SYN Scan | probe | 3 |
| CAPEC-300 | MITRE CAPEC-300: Port Scanning | probe | 4 |
| CAPEC-308 | MITRE CAPEC-308: UDP Scan | probe | 2 |
| CAPEC-312 | MITRE CAPEC-312: Active OS Fingerprinting | probe | 2 |
| CAPEC-469 | MITRE CAPEC-469: HTTP DoS | flood | 1 |
| CAPEC-482 | MITRE CAPEC-482: TCP Flood | flood | 1 |
| CAPEC-486 | MITRE CAPEC-486: UDP Flood | flood | 1 |
| CAPEC-487 | MITRE CAPEC-487: ICMP Flood | flood | 1 |
| CAPEC-488 | MITRE CAPEC-488: HTTP Flood | flood | 1 |
| CAPEC-489 | MITRE CAPEC-489: SSL Flood | flood | 2 |
| CAPEC-49 | MITRE CAPEC-49: Password Brute Forcing | bruteforce | 2 |
| CAPEC-63 | MITRE CAPEC-63: Cross-Site Scripting (XSS) | web | 1 |
| CAPEC-66 | MITRE CAPEC-66: SQL Injection | web | 2 |
| CAPEC-87 | MITRE CAPEC-87: Forceful Browsing | web | 1 |
| OWASP_SQLI-1 | OWASP SQL Injection Prevention Cheat Sheet: Introduction | web | 7 |
| OWASP_SQLI-2 | OWASP SQL Injection Prevention Cheat Sheet: Primary Defenses | web | 1 |
| OWASP_XSS-1 | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction | web | 2 |
| ZEEK-CONN-STATE-OTH | Zeek Conn::Info: conn_state OTH | all | 1 |
| ZEEK-CONN-STATE-REJ | Zeek Conn::Info: conn_state REJ | all | 1 |
| ZEEK-CONN-STATE-RSTO | Zeek Conn::Info: conn_state RSTO | all | 1 |
| ZEEK-CONN-STATE-RSTOS0 | Zeek Conn::Info: conn_state RSTOS0 | all | 1 |
| ZEEK-CONN-STATE-RSTR | Zeek Conn::Info: conn_state RSTR | all | 1 |
| ZEEK-CONN-STATE-RSTRH | Zeek Conn::Info: conn_state RSTRH | all | 1 |
| ZEEK-CONN-STATE-S0 | Zeek Conn::Info: conn_state S0 | all | 1 |
| ZEEK-CONN-STATE-S1 | Zeek Conn::Info: conn_state S1 | all | 1 |
| ZEEK-CONN-STATE-S2 | Zeek Conn::Info: conn_state S2 | all | 1 |
| ZEEK-CONN-STATE-S3 | Zeek Conn::Info: conn_state S3 | all | 1 |
| ZEEK-CONN-STATE-SF | Zeek Conn::Info: conn_state SF | all | 1 |
| ZEEK-CONN-STATE-SH | Zeek Conn::Info: conn_state SH | all | 1 |
| ZEEK-CONN-STATE-SHR | Zeek Conn::Info: conn_state SHR | all | 1 |
| ZEEK-HISTORY-LETTERS | Zeek Conn::Info: history letters | all | 1 |
| ZEEK-HISTORY-RULES | Zeek Conn::Info: history rules | all | 1 |
| ZEEK-MISSED-BYTES | Zeek Conn::Info: missed_bytes | all | 1 |