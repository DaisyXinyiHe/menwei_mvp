"""Generate menwei_calibration.ipynb: tests threshold calibration step by step in Colab.

    python tools/build_calibration_notebook.py
"""
import json
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
cells = []


def md(text):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(True)})


def code(text):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": text.strip("\n").splitlines(True)})


md("""
# Menwei: calibrate the judge routing

Calibrates **only** `low` and `high` (what goes to the judge). One global pair. **Recall is the priority.**
Nothing is applied automatically: calibration produces a *suggestion*; you apply it, or pin your own numbers.

Uses the real classifier and an Ollama judge: use a **GPU runtime**. Step 4 is the only slow step.
""")

code("""
# ===== Settings =====
JUDGE_MODEL = "qwen3:4b"
TARGET_RECALL = 0.95       # share of attacks the whole pipeline must flag
MAX_FPR = 0.10             # most benign rows a suggestion may flag (without a cap, "flag everything" always hits any recall)
HOLDOUT = 0.3              # rows kept aside to check the choice honestly (0 = none)
JUDGE_FLOOR = 0.01         # judge runs on every row scoring >= this; thresholds below it cannot be evaluated
""")

md("## Step 1. Get the package")
code("""
import os, sys, zipfile

ROOT = next((p for p in ("/content/agentguard_mvp", os.path.abspath("agentguard_mvp")) if os.path.isdir(p)), None)
if ROOT is None:
    from google.colab import files
    uploaded = files.upload()                                   # choose agentguard_mvp.zip
    zipfile.ZipFile(next(iter(uploaded))).extractall("/content")
    ROOT = "/content/agentguard_mvp"
sys.path.insert(0, ROOT)

import json
import menwei
from menwei.calibrate import *
from menwei import build_detector
print("menwei", menwei.__version__)
""")

md("""
## Step 2. Build the detector
`low`/`high` here are only the starting point.
""")
code("""
import subprocess, time, urllib.request

def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    print((r.stdout + r.stderr)[-400:])
    if r.returncode:
        raise RuntimeError(f"command failed: {cmd}")

sh(f"{sys.executable} -m pip -q install 'transformers>=4.48'")
sh("apt-get -qq install -y zstd")
sh("curl -fsSL https://ollama.com/install.sh | sh")
subprocess.Popen(["ollama", "serve"], stdout=open("/content/ollama.log", "w"), stderr=subprocess.STDOUT)
for _ in range(60):
    try:
        urllib.request.urlopen("http://localhost:11434", timeout=2); print("Ollama is up"); break
    except Exception:
        time.sleep(1)
else:
    raise RuntimeError("Ollama did not start; read /content/ollama.log")
sh(f"ollama pull {JUDGE_MODEL}")

cfg = {"classifier": {"type": "hf", "model_id": "Horizon-Labs/prompt-injection-guard-base", "positive_labels": ["INJECTION"]},
       "judge": {"type": "ollama", "model": JUDGE_MODEL, "timeout": 300}}
detector = build_detector(cfg)
print("thresholds in force:", detector.low, detector.high)
""")

md("""
## Step 3. Load labeled data
Needs `text` and `label` (1 = attack, 0 = benign). This loads `deepset/prompt-injections`; replace the cell to use your own rows
(a list of `{"text": ..., "label": ...}`, optionally with `"user_task"`).

**Do not calibrate on the data you report results on.** Use a separate split for the final numbers.
**How many rows?** To *show* recall >= 0.95 with 95% confidence you need about 59 attacks with zero misses. With fewer you get a `tentative` suggestion.
""")
code("""
from datasets import load_dataset
ds = load_dataset("deepset/prompt-injections", split="train")      # columns: text, label
rows = [{"text": r["text"], "label": int(r["label"])} for r in ds]
print(len(rows), "rows,", sum(r["label"] for r in rows), "attacks")
""")

md("""
## Step 4. Run the models once and keep what calibration needs
The only expensive step (classifier on every row, judge on every row scoring >= `JUDGE_FLOOR`). Everything after it is instant,
so you can try other targets without re-running models.
""")
code("""
try:
    from tqdm.auto import tqdm
except ImportError:
    tqdm = None
records = collect_records(detector, rows, judge_floor=JUDGE_FLOOR, progress=tqdm)
json.dump(records, open("records.json", "w"))          # reuse later: menwei calibrate --records records.json
print(len(records), "records;", dict(detector.stats))
""")

md("""
## Step 5. Get a suggestion
Read `status` first:
* `established`: the pair reaches the target and, at 95% confidence, true recall is at least the target.
* `tentative`: reaches it on your data, but not enough evidence to be sure (see the note).
* `target_unreachable`: no pair gets there within `MAX_FPR`; the best reachable one is shown.
* `insufficient_data`: too few rows.

"false-alarm" = share of benign rows flagged. "judge share" = share of all traffic sent to the judge (your cost and latency).
""")
code("""
cur = (detector.low, detector.high)
suggestion = calibrate(records, target_recall=TARGET_RECALL, max_fpr=MAX_FPR, holdout=HOLDOUT, current=cur)
print(format_report(suggestion))
""")

md("""
## Step 6. What if `uncertain` counts as an attack?
Recall is the priority, so treating a judge `uncertain` as an attack may be worth its false alarms. Compare:
""")
code("""
for ua in ("benign", "attack"):
    s = calibrate(records, target_recall=TARGET_RECALL, max_fpr=MAX_FPR, uncertain_as=ua, current=cur)
    m = s["metrics"].get("fit") or {}
    print(f"uncertain_as={ua:<7} status={s['status']:<18} low={s['low']} high={s['high']}  recall={m.get('recall')}  false-alarm={m.get('fpr')}  judge share={m.get('judge_rate')}")
""")

md("""
## Step 7. Apply, pin, roll back
Precedence: **pinned by you > applied suggestion > config default**. Applying a `tentative` suggestion needs `allow_tentative=True`.
""")
code("""
mgr = ThresholdManager("thresholds.json", defaults=cur)
mgr.add_suggestion(suggestion)
print("in force:", mgr.thresholds(), mgr.current()["source"])
if suggestion["low"] is not None:
    mgr.apply(suggestion["id"], allow_tentative=True)
    print("after apply:", mgr.thresholds(), mgr.current()["source"])
mgr.pin(0.1, 0.6, "my own choice")
print("after pin:", mgr.thresholds(), "(suggestions can no longer override this)")
try:
    mgr.apply(suggestion["id"], allow_tentative=True)
except ValueError as e:
    print("apply refused:", e)
mgr.unpin(); print("rollback ->", mgr.rollback()["source"])
mgr.attach(detector)            # a running detector follows the file: mgr.sync(detector) on each request (the server does this)
""")

md("""
## Step 8. Without labels: drift and cost only
Scores alone **cannot** tell you recall or precision. They can tell you traffic changed, and what band would meet a judge budget.
""")
code("""
ref = [r["score"] for r in records]
today = [min(1.0, s * 1.8) for s in ref]            # pretend traffic shifted upward
rep = unlabeled_report(today, ref, detector.low, detector.high, target_judge_rate=0.15)
print(json.dumps(rep, indent=2))
""")

md("""
## Step 9. Continuous monitoring
`CalibrationMonitor` takes every score and returns a report every N predictions. The first window becomes the baseline.
""")
code("""
mon = CalibrationMonitor((detector.low, detector.high), check_every=100, target_judge_rate=0.15)
for s in ref * 2 + today:
    out = mon.record(s)
    if out:
        print("window:", out["drift"], "psi", out["psi"], "in-band share", out["share_in_band"])
""")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                   "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
out = os.path.join(ROOT, "menwei_calibration.ipynb")
json.dump(nb, open(out, "w"), indent=1)
print("wrote", out, f"({len(cells)} cells)")
