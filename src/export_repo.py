"""
Make a clean copy of the project for the public repository.

  python src/export_repo.py --dest ..\\nids-agent-public            (Windows)
  python src/export_repo.py --dest ../nids-agent-public             (Linux)

What it does
- Copies the project into --dest, leaving out what must not or need not be published: the raw dataset (download
  from Kaggle, see README), local rebuild folders, LLM weight files, caches, staging folders, and files that identify
  the machine (the Windows battery report). Use --include-detector to copy the trained detector model too.
- In every text file it replaces Windows/macOS/Linux home-folder paths (C:\\Users\\<name>\\..., /Users/<name>/...,
  /home/<name>/...) and the current user's home folder by "~", and the computer name by "<computer>". The user name
  and computer name are read from this machine at run time; they are never written into this script.
- Scans the copy again afterwards and STOPS with an error if anything identifying remains.
- Writes EXPORT_MANIFEST.json (file list with SHA-256, and per file how many replacements were made).
- With --tidy (used for the GitHub copy): moves the Windows launchers (run_*.ps1, start_*.cmd) from the project root
  into scripts/windows/ and rewrites their paths so that they still run from the project root; copies only the chosen
  detector (models/detector_5class_rf.joblib) so that an investigation runs without retraining.
Nothing in the project folder itself is changed.
"""
import argparse
import getpass
import hashlib
import json
import os
import re
import shutil
import socket
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDE_DIRS = {"data/raw", "data/repro_check", "models/llm", "staging_dev7", "__pycache__", ".git", ".ipynb_checkpoints"}
EXCLUDE_FILES = {"results/evaluation/battery_report_2026-12-13.html", "prep_time.log"}
EXCLUDE_SUFFIXES = {".pyc", ".gguf"}
TEXT_SUFFIXES = {".py", ".md", ".txt", ".json", ".jsonl", ".csv", ".ps1", ".cmd", ".log", ".html", ".yaml", ".yml", ".toml", ".cfg", ".ini", ""}
HOME_PATTERNS = [re.compile(r"[A-Za-z]:\\\\?Users\\\\?[^\\\\/\"'\r\n<>|]+", re.I),      # C:\Users\name  or C:\\Users\\name
                 re.compile(r"/Users/[^/\"'\s]+"), re.compile(r"/home/[^/\"'\s]+")]


def read_text(p):
    b = p.read_bytes()
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        return b.decode("utf-16"), "utf-16"
    try:
        return b.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return None, None


def identifiers():
    names = set()
    for v in (getpass.getuser(), os.environ.get("USERNAME"), os.environ.get("USER"), Path.home().name):
        if v and len(v) >= 3:
            names.add(v)
    hosts = {h for h in (socket.gethostname(), os.environ.get("COMPUTERNAME")) if h and len(h) >= 3}
    return names, hosts


def clean(text, names, hosts):
    n = 0
    for pat in HOME_PATTERNS:
        text, k = pat.subn("~", text); n += k
    home = str(Path.home())
    for h in {home, home.replace("\\", "/"), home.replace("\\", "\\\\")}:
        if h and h in text:
            n += text.count(h); text = text.replace(h, "~")
    for h in hosts:
        text, k = re.subn(re.escape(h), "<computer>", text, flags=re.I); n += k
    return text, n


def leftovers(text, names, hosts):
    found = [m.group(0) for pat in HOME_PATTERNS for m in pat.finditer(text)]
    found += [x for x in names | hosts if re.search(re.escape(x), text, re.I)]
    return found


FINAL_DETECTOR = "models/detector_5class_rf.joblib"
LAUNCHER_DIR = "scripts/windows"


def is_root_launcher(rel):
    return "/" not in rel and (rel.startswith("run_") and rel.endswith(".ps1") or rel.startswith("start_") and rel.endswith(".cmd"))


def relocate_launcher(rel, text):
    """Rewrite a root launcher so that it works from scripts/windows/ (two levels below the project root)."""
    if rel.endswith(".ps1"):
        text = text.replace("Set-Location -Path $PSScriptRoot", "Set-Location -Path (Join-Path $PSScriptRoot '..\\..')")
        text = text.replace("Join-Path $PSScriptRoot 'configs", "Join-Path $PSScriptRoot '..\\..\\configs")
        text = text.replace("powershell -ExecutionPolicy Bypass -File $s", "powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $s)")
        text = re.sub(r"(#.*-File )(run_[^\s]+\.ps1)", r"\1scripts\\windows\\\2", text)   # usage comments
    else:
        text = text.replace('cd /d "%~dp0"', 'cd /d "%~dp0..\\.."')
        text = re.sub(r'-File (run_[^\s"]+\.ps1)', r'-File "%~dp0\1"', text)
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", required=True); ap.add_argument("--include-detector", action="store_true")
    ap.add_argument("--tidy", action="store_true", help="launchers into scripts/windows/; copy the final detector")
    a = ap.parse_args()
    dest = Path(a.dest).resolve()
    if dest == ROOT or ROOT in dest.parents:
        raise SystemExit("--dest must be outside the project folder")
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit("--dest exists and is not empty; choose a new folder")
    names, hosts = identifiers()
    manifest, problems, n_files, n_repl = [], [], 0, 0
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT).as_posix()
        if p.is_dir() or any(rel == d or rel.startswith(d + "/") or f"/{d}/" in f"/{rel}" for d in EXCLUDE_DIRS):
            continue
        if rel in EXCLUDE_FILES or p.suffix.lower() in EXCLUDE_SUFFIXES:
            continue
        if rel.startswith("models/") and not a.include_detector and not (a.tidy and rel == FINAL_DETECTOR):
            continue
        out_rel = f"{LAUNCHER_DIR}/{rel}" if a.tidy and is_root_launcher(rel) else rel
        out = dest / out_rel; out.parent.mkdir(parents=True, exist_ok=True)
        k = 0
        if rel == "src/export_repo.py":                 # its own patterns look like paths: copy unchanged
            shutil.copy2(p, out)
        elif p.suffix.lower() in TEXT_SUFFIXES:
            text, enc = read_text(p)
            if text is not None:
                text, k = clean(text, names, hosts)
                if out_rel != rel:
                    text = relocate_launcher(rel, text)
                bad = leftovers(text, names, hosts)
                if bad:
                    problems.append({"file": rel, "found": sorted(set(bad))[:3]})
                out.write_bytes(text.encode(enc))
            else:
                shutil.copy2(p, out)
        else:
            shutil.copy2(p, out)
        n_files += 1; n_repl += k
        manifest.append({"file": out_rel, "sha256": hashlib.sha256(out.read_bytes()).hexdigest(), "replacements": k})
    json.dump({"files": n_files, "replacements": n_repl, "excluded_dirs": sorted(EXCLUDE_DIRS),
               "excluded_files": sorted(EXCLUDE_FILES), "detector_included": a.include_detector, "manifest": manifest},
              open(dest / "EXPORT_MANIFEST.json", "w"), indent=1)
    print(f"copied {n_files} files; {n_repl} replacements in {sum(1 for m in manifest if m['replacements'])} files")
    if problems:
        print("STOP: identifying text remains in:")
        for x in problems[:20]:
            print("  ", x["file"])
        raise SystemExit(1)
    print("OK: no user name, computer name or home-folder path found in the copy")


if __name__ == "__main__":
    main()
