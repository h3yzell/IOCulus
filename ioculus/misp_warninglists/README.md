# MISP warning lists used by Baseline B

This folder holds a pinned snapshot of selected lists from
[MISP/misp-warninglists](https://github.com/MISP/misp-warninglists), in the same
layout as that repository (`<list-name>/list.json`). Baseline B
(`ioculus/baselines.py`) loads every `*/list.json` found here.

Do not edit the lists by hand. Install or update them with:

```powershell
python scripts/update_warninglists.py
```

The script writes each list unchanged and records the MISP commit, download
time and list versions in `manifest.json`. Commit this folder so both team
members, and every evaluation run, use the same snapshot. To reproduce an
older snapshot, pass its commit: `python scripts/update_warninglists.py --ref <commit>`.

The default selection, and why some lists are left out, is documented at the
top of `scripts/update_warninglists.py`.
