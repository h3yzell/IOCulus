"""Print the shape of a CAPEv2 report so you know which fields exist.

Usage:  python scripts\\explore.py data\\raw\\dev\\qakbot_29f25586761f.json
"""
import json
import sys
from pathlib import Path


def size(v):
    return len(v) if isinstance(v, (list, dict, str)) else v


def main():
    path = Path(sys.argv[1])
    r = json.loads(path.read_text(encoding="utf-8"))
    print(f"== {path.name}  ({path.stat().st_size / 1e6:.1f} MB)\n")

    print("Top-level sections (name: size):")
    for k, v in r.items():
        print(f"  {k}: {type(v).__name__} {size(v) if not isinstance(v, (int, float)) else v}")

    tf = (r.get("target") or {}).get("file") or {}
    print("\nTarget file:")
    for k in ("name", "type", "size", "sha256"):
        print(f"  {k}: {tf.get(k)}")

    net = r.get("network") or {}
    print("\nNetwork sections:")
    for k, v in net.items():
        if isinstance(v, list):
            print(f"  {k}: {len(v)} items")
            if v:
                print(f"     first -> {json.dumps(v[0])[:250]}")

    dropped = r.get("dropped") or []
    print(f"\nDropped files: {len(dropped)}")
    for d in dropped[:3]:
        print(f"  {d.get('name')}  {d.get('type', '')[:50]}  {d.get('sha256')}")

    sigs = r.get("signatures") or []
    print(f"\nCAPE signatures ({len(sigs)}):")
    for s in sigs[:25]:
        print(f"  [{s.get('severity')}] {s.get('name')}: {str(s.get('description'))[:80]}")

    summ = (r.get("behavior") or {}).get("summary") or {}
    print("\nBehaviour summary:")
    for k, v in summ.items():
        print(f"  {k}: {size(v)}")
    for cmd in (summ.get("executed_commands") or [])[:5]:
        print(f"     cmd -> {cmd[:150]}")


if __name__ == "__main__":
    main()
