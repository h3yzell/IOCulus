"""Pick a reproducible sample of CAPEv2 reports straight from the Avast-CTU zip.

Never unzips the whole archive (560 GB). For each family it shuffles the
samples with a fixed seed, opens reports one at a time inside the zip, keeps
only those that have network data, and writes the chosen ones to
data/raw/dev and data/raw/eval plus a provenance manifest.

Run from the ioculus project folder:
    python scripts\\select_reports.py
"""
import csv
import json
import random
import zipfile
from pathlib import Path

DATASET = Path.home() / "Downloads" / "Public_Avast_CTU_CAPEv2_Dataset_Full"
ZIP_PATH = DATASET / "public_full_reports.zip"
LABELS_CSV = DATASET / "public_labels.csv"

FAMILIES = ["Emotet", "Qakbot"]
PER_FAMILY = 15      # 10 dev + 5 eval (about 70/30)
N_DEV = 10
SEED = 42            # fixed so the selection is reproducible
MAX_MB = 100         # skip huge reports (too big to handle / send to an LLM)
MAX_CHECKS = 400     # stop looking after this many reports per family

OUT = Path("data") / "raw"
NET_KEYS = ("hosts", "domains", "dns", "http")


def network_counts(report: dict) -> dict:
    net = report.get("network") or {}
    return {k: len(net.get(k) or []) for k in NET_KEYS}


def main():
    print("Reading zip index (can take a minute for an 18 GB zip)...")
    zf = zipfile.ZipFile(ZIP_PATH)
    entries = {
        Path(i.filename).stem.lower(): i
        for i in zf.infolist()
        if i.filename.lower().endswith(".json") and "__macosx" not in i.filename.lower()
    }
    print(f"{len(entries)} reports in zip")

    labels = {}
    with LABELS_CSV.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["classification_family"] in FAMILIES:
                labels[row["sha256"].lower()] = row

    rng = random.Random(SEED)
    manifest = []
    for fam in FAMILIES:
        hashes = sorted(h for h, r in labels.items()
                        if r["classification_family"] == fam and h in entries)
        rng.shuffle(hashes)
        picked, checked, too_big, no_net = [], 0, 0, 0
        for h in hashes:
            if len(picked) == PER_FAMILY or checked == MAX_CHECKS:
                break
            info = entries[h]
            if info.file_size > MAX_MB * 1_000_000:
                too_big += 1
                continue
            checked += 1
            raw = zf.read(info)
            try:
                counts = network_counts(json.loads(raw))
            except json.JSONDecodeError:
                continue
            if not any(counts.values()):
                no_net += 1
                continue
            split = "dev" if len(picked) < N_DEV else "eval"
            dest = OUT / split / f"{fam.lower()}_{h[:12]}.json"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)  # original bytes, unchanged (needed for evidence checks)
            picked.append(h)
            row = labels[h]
            manifest.append({
                "sha256": h, "family": fam, "type": row["classification_type"],
                "date": row["date"], "split": split, "file": dest.name,
                "size_mb": round(info.file_size / 1e6, 1), **counts,
                "source": "Avast-CTU Public CAPEv2 Dataset (full)",
            })
            print(f"  {fam} {len(picked):2}/{PER_FAMILY} {dest.name} {counts}")
        print(f"{fam}: checked {checked}, no network {no_net}, "
              f"too big {too_big}, picked {len(picked)}")

    if not manifest:
        print("Nothing picked - check the zip layout and family names.")
        return
    with open(Path("data") / "manifest.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=manifest[0].keys())
        w.writeheader()
        w.writerows(manifest)
    print("Wrote data/manifest.csv")


if __name__ == "__main__":
    main()
