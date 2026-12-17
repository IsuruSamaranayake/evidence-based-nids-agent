"""
Build the local security-knowledge collection used by the agent's `retrieve_security_knowledge` tool.

Sources (all open licences, fetched verbatim from their official GitHub repositories):
  - MITRE ATT&CK Enterprise (STIX 2.1)  github.com/mitre-attack/attack-stix-data   ATT&CK Terms of Use
  - MITRE CAPEC (STIX 2.1)              github.com/mitre/cti                      CAPEC Terms of Use
  - Zeek Conn::Info field documentation github.com/zeek/zeek (main.zeek)          BSD-style licence
  - OWASP Cheat Sheet Series            github.com/OWASP/CheatSheetSeries         CC BY-SA 4.0

Only entries relevant to the five classes (benign, flood, probe, bruteforce, web) are kept. Each entry is
split into passages of at most ~120 words; each passage gets a stable ID, the source title, URL,
licence and the SHA-256 of the downloaded source file.

Usage: python src/build_knowledge.py            -> knowledge/passages.jsonl, knowledge/SOURCES.md
       python src/build_knowledge.py --offline  (re-build from knowledge/raw/ without downloading)
"""
import argparse
import datetime as dt
import hashlib
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KD = ROOT / "knowledge"; RAW = KD / "raw"

SOURCES = {
    "attack": ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
               "MITRE ATT&CK Enterprise (STIX 2.1)", "ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)"),
    "capec": ("https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json",
              "MITRE CAPEC (STIX 2.1)", "CAPEC Terms of Use (https://capec.mitre.org/about/termsofuse.html)"),
    "zeek_main": ("https://raw.githubusercontent.com/zeek/zeek/master/scripts/base/protocols/conn/main.zeek",
                  "Zeek source documentation: Conn::Info (base/protocols/conn/main.zeek)",
                  "BSD-style licence (https://github.com/zeek/zeek/blob/master/COPYING)"),
    "owasp_sqli": ("https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md",
                   "OWASP SQL Injection Prevention Cheat Sheet", "CC BY-SA 4.0"),
    "owasp_xss": ("https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.md",
                  "OWASP Cross Site Scripting Prevention Cheat Sheet", "CC BY-SA 4.0"),
}

# Selected entries, with the dataset classes they relate to (used only to document coverage).
ATTACK_IDS = {
    "T1046": "probe", "T1595": "probe", "T1595.001": "probe", "T1595.002": "probe", "T1595.003": "web",
    "T1498": "flood", "T1498.001": "flood", "T1498.002": "flood",
    "T1499": "flood", "T1499.001": "flood", "T1499.002": "flood", "T1499.003": "flood",
    "T1110": "bruteforce", "T1110.001": "bruteforce", "T1110.003": "bruteforce",
    "T1190": "web",
}
CAPEC_IDS = {
    "CAPEC-125": "flood", "CAPEC-482": "flood", "CAPEC-486": "flood", "CAPEC-487": "flood",
    "CAPEC-488": "flood", "CAPEC-469": "flood", "CAPEC-489": "flood",
    "CAPEC-300": "probe", "CAPEC-287": "probe", "CAPEC-308": "probe", "CAPEC-312": "probe", "CAPEC-169": "probe",
    "CAPEC-49": "bruteforce", "CAPEC-112": "bruteforce", "CAPEC-16": "bruteforce",
    "CAPEC-66": "web", "CAPEC-63": "web", "CAPEC-87": "web",
}


def fetch(key):
    url = SOURCES[key][0]
    path = RAW / (key + Path(url).suffix)
    if not path.exists():
        RAW.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=120) as r:
            path.write_bytes(r.read())
    return path


def chunk(text, max_words=120):
    """Split on paragraphs, then pack sentences into passages of at most ~max_words words."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text)                     # ATT&CK inline citation markers
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1", text)       # markdown links -> text
    out = []
    for para in [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]:
        sents = re.split(r"(?<=[.!?])\s+", " ".join(para.split()))
        cur = []
        for s in sents:
            if cur and len(" ".join(cur + [s]).split()) > max_words:
                out.append(" ".join(cur)); cur = []
            cur.append(s)
        if cur:
            out.append(" ".join(cur))
    # merge very short fragments into the previous passage
    merged = []
    for p in out:
        if merged and len(p.split()) < 15 and len((merged[-1] + " " + p).split()) <= max_words + 20:
            merged[-1] += " " + p
        else:
            merged.append(p)
    return merged


def stix_entries(path, wanted, id_source):
    data = json.load(open(path, encoding="utf-8"))
    out = {}
    for o in data["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        for ref in o.get("external_references", []):
            if ref.get("source_name") == id_source and ref.get("external_id") in wanted:
                desc = o.get("description", "")
                ext = o.get("x_capec_extended_description", "")
                out[ref["external_id"]] = {"name": o["name"], "url": ref.get("url", ""),
                                           "text": desc + ("\n\n" + ext if ext else "")}
    return out


def zeek_field_docs(path):
    """Verbatim '##' documentation of the conn_state, history and missed_bytes fields of Conn::Info.
    conn_state is split into one passage per state so that a query such as 'S0' retrieves its definition."""
    lines = path.read_text(encoding="utf-8").splitlines()
    out, buf = [], []
    for ln in lines:
        st = ln.strip()
        if st.startswith("##"):
            buf.append(st[2:].strip()); continue
        m = re.match(r"(\w+):\s", st)
        if m and buf and m.group(1) in ("conn_state", "history", "missed_bytes"):
            out.append((m.group(1), "\n".join(buf)))
        if st:
            buf = []
    res = []
    for field, doc in out:
        if field == "conn_state":
            for m in re.finditer(r"\* (\w+): (.*?)(?=\n\s*\n\* |\Z)", doc, re.S):
                res.append((f"conn_state {m.group(1)}", f"Zeek conn_state {m.group(1)}: " + " ".join(m.group(2).split())))
        elif field == "history":
            table = re.findall(r"^([a-z^])\s{2,}(.+)$", doc, re.M)
            res.append(("history letters", "Zeek history field letters (upper case = originator, lower case = "
                        "responder): " + "; ".join(f"{a} = {b.strip()}" for a, b in table) + "."))
            rest = doc.split("======\n##")[-1] if False else doc[doc.rfind("======") + 6:]
            res.append(("history rules", " ".join(rest.split())))
        else:
            res.append((field, f"Zeek {field}: " + " ".join(doc.split())))
    return res


def md_intro(path, max_sections=2):
    txt = path.read_text(encoding="utf-8")
    secs = re.split(r"(?m)^#{1,3} ", txt)
    keep = []
    for s in secs[1:]:
        title, _, body = s.partition("\n")
        if re.search(r"introduction|what is|primary defenses|attack", title, re.I):
            keep.append((title.strip(), re.sub(r"```.*?```", "", body, flags=re.S)))
        if len(keep) >= max_sections:
            break
    return keep


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--offline", action="store_true"); a = ap.parse_args()
    meta, passages = {}, []
    for key in SOURCES:
        p = (RAW / (key + Path(SOURCES[key][0]).suffix)) if a.offline else fetch(key)
        meta[key] = {"url": SOURCES[key][0], "title": SOURCES[key][1], "licence": SOURCES[key][2],
                     "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "file": p.name,
                     "retrieved": dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc).strftime("%Y-%m-%d")}

    def add(src_key, doc_id, title, url, text, cls):
        for i, t in enumerate(chunk(text)):
            if len(t.split()) < 12:
                continue
            passages.append({"passage_id": f"{doc_id}#p{i + 1}", "doc_id": doc_id, "title": title, "url": url,
                             "source": meta[src_key]["title"], "licence": meta[src_key]["licence"],
                             "source_sha256": meta[src_key]["sha256"], "related_class": cls, "text": t})

    for tid, e in sorted(stix_entries(RAW / meta["attack"]["file"], ATTACK_IDS, "mitre-attack").items()):
        add("attack", f"ATTACK-{tid}", f"MITRE ATT&CK {tid}: {e['name']}", e["url"], e["text"], ATTACK_IDS[tid])
    for cid, e in sorted(stix_entries(RAW / meta["capec"]["file"], CAPEC_IDS, "capec").items()):
        add("capec", cid, f"MITRE {cid}: {e['name']}", e["url"], e["text"], CAPEC_IDS[cid])
    for t, body in zeek_field_docs(RAW / meta["zeek_main"]["file"]):
        doc = "ZEEK-" + re.sub(r"[^A-Za-z0-9]+", "-", t).upper().strip("-")
        passages.append({"passage_id": f"{doc}#p1", "doc_id": doc, "title": f"Zeek Conn::Info: {t}",
                         "url": "https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html",
                         "source": meta["zeek_main"]["title"], "licence": meta["zeek_main"]["licence"],
                         "source_sha256": meta["zeek_main"]["sha256"], "related_class": "all", "text": body})
    for key, cls in (("owasp_sqli", "web"), ("owasp_xss", "web")):
        for i, (t, body) in enumerate(md_intro(RAW / meta[key]["file"])):
            add(key, f"{key.upper()}-{i + 1}", f"{SOURCES[key][1]}: {t}",
                "https://cheatsheetseries.owasp.org/cheatsheets/" + Path(SOURCES[key][0]).name.replace(".md", ".html"),
                body, cls)

    KD.mkdir(exist_ok=True)
    with open(KD / "passages.jsonl", "w", encoding="utf-8") as f:
        for p in passages:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
    found = {p["doc_id"] for p in passages}
    missing = [i for i in ATTACK_IDS if f"ATTACK-{i}" not in found] + [i for i in CAPEC_IDS if i not in found]
    L = ["# Knowledge collection: sources\n", "Built by `src/build_knowledge.py`. Passages are verbatim text from the "
         "sources below (inline citation markers and markup removed), split into chunks of at most ~120 words. "
         "Zeek field-definition passages are the verbatim '##' comments of Conn::Info, prefixed with the field "
         "name (e.g. 'Zeek conn_state S0:') so that they can be retrieved by state name.\n",
         "| Source | Licence | Retrieved | SHA-256 (first 16) |", "|---|---|---|---|"]
    for k, m in meta.items():
        L.append(f"| [{m['title']}]({m['url']}) | {m['licence']} | {m['retrieved']} | `{m['sha256'][:16]}` |")
    L += ["", f"Documents: {len(found)}; passages: {len(passages)}.", "",
          "| Document | Title | Related class | Passages |", "|---|---|---|---|"]
    for d in sorted(found):
        ps = [p for p in passages if p["doc_id"] == d]
        L.append(f"| {d} | {ps[0]['title']} | {ps[0]['related_class']} | {len(ps)} |")
    if missing:
        L += ["", "Requested but not found (revoked, deprecated or renamed): " + ", ".join(missing)]
    (KD / "SOURCES.md").write_text("\n".join(L), encoding="utf-8")
    print(f"{len(passages)} passages from {len(found)} documents; missing: {missing}")


if __name__ == "__main__":
    main()
