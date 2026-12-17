"""Size and privacy check of an exported repository copy.

Usage: python src/qa/repo_size_check.py <folder> [name ...]
Prints the file count and total size, every file over 25 MB (GitHub refuses files over 100 MB and warns above
50 MB), and every text file that contains one of the given names (case-insensitive). Exit code 1 if a file is
over 100 MB or a name is found.
"""
import os
import sys


def main():
    root = sys.argv[1]
    names = [n.lower() for n in sys.argv[2:]]
    total, count, big, hits = 0, 0, [], []
    for r, _, files in os.walk(root):
        for f in files:
            p = os.path.join(r, f)
            s = os.path.getsize(p)
            total += s
            count += 1
            if s > 25e6:
                big.append((s, os.path.relpath(p, root)))
            if names and s < 50e6:
                try:
                    with open(p, "rb") as fh:
                        low = fh.read().lower()
                    for n in names:
                        if n.encode() in low:
                            hits.append((os.path.relpath(p, root), n))
                except OSError:
                    pass
    print(f"files {count}, total {total / 1e6:.1f} MB")
    for s, p in sorted(big, reverse=True):
        print(f"LARGE {s / 1e6:.1f} MB  {p}" + ("  (over GitHub's 100 MB limit)" if s > 100e6 else ""))
    print(f"name hits: {len(hits)}")
    for p, n in hits[:50]:
        print(f"NAME '{n}' in {p}")
    bad = any(s > 100e6 for s, _ in big) or bool(hits)
    print("RESULT:", "PROBLEM" if bad else "OK")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
