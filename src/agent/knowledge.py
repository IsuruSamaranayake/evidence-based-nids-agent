"""Local BM25 retrieval over knowledge/passages.jsonl (no external services, no embedding model)."""
import json
import math
import re
from collections import Counter
from pathlib import Path

TOKEN = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
STOP = set("a an the and or of to in on for with by is are was were be been this that these those it its as at from "
           "may can which such into than then also not no only other their they them there use used using via".split())


def tokenize(text):
    return [t for t in TOKEN.findall(text.lower()) if t not in STOP]


class KnowledgeBase:
    def __init__(self, path, k1=1.5, b=0.75):
        self.passages = [json.loads(l) for l in open(path, encoding="utf-8")]
        self.by_id = {p["passage_id"]: p for p in self.passages}
        # index title + text so that technique names and state names are searchable
        self.docs = [tokenize(p["title"] + " " + p["text"]) for p in self.passages]
        self.k1, self.b = k1, b
        self.avgdl = sum(map(len, self.docs)) / len(self.docs)
        df = Counter(t for d in self.docs for t in set(d))
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
        self.tf = [Counter(d) for d in self.docs]

    def search(self, query, top_k=3):
        q = tokenize(query)
        scores = []
        for i, (tf, d) in enumerate(zip(self.tf, self.docs)):
            s = 0.0
            for t in q:
                if t in tf:
                    f = tf[t]
                    s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * len(d) / self.avgdl))
            if s > 0:
                scores.append((s, i))
        scores.sort(reverse=True)
        return [(round(s, 3), self.passages[i]) for s, i in scores[:top_k]]
