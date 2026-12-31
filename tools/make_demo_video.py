#!/usr/bin/env python3
"""Regenerate docs/soroban-sentinel-demo.mp4 (2:00, subtitled slide deck).

Requires: python3 + Pillow + ffmpeg on PATH.
Usage:    python3 tools/make_demo_video.py [output.mp4]

Every number on the slides is taken from a verified run of the scanner
(npm test 19/19, demo vaults 0/100 vs 88/100, real scans token 76/B and
atomic_swap 64/C re-scanned 2026-12-30 with all 19 detectors, no new
findings, scores unchanged). If a score or detector count changes,
update the slides here and re-render.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
BG = (11, 14, 20)
ACCENT = (124, 92, 255)
TEXT = (230, 235, 245)
BODY = (201, 214, 238)
SUB = (250, 230, 170)

FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/truetype/liberation"]


def font(name, size):
    for d in FONT_DIRS:
        p = Path(d) / name
        if p.exists():
            return ImageFont.truetype(str(p), size)
    return ImageFont.load_default()


TITLE = font("DejaVuSans-Bold.ttf", 46)
MONO = font("DejaVuSansMono.ttf", 27)
SUBF = font("DejaVuSans.ttf", 25)

# (title, body lines, subtitle) — 8 slides x 15s = 120s
SLIDES = [
    ("SOROBAN SENTINEL",
     ["Security scanner + on-chain audit attestation",
      "for Soroban smart contracts",
      "",
      "Stellar Hacks: Full Orbit 2026",
      "",
      "Try it live, no install, no wallet:",
      "raw.githack.com/lusiana27/soroban-sentinel",
      "  /main/web/index.html"],
     "Soroban developers deploy without a fast, Soroban-specific security check. Sentinel fixes that."),
    ("THE PROBLEM",
     ["Generic Rust linters don't know Soroban:",
      "",
      "- state mutator without require_auth = drained",
      "- unguarded initialize = admin takeover",
      "- archived storage silently bricks a contract",
      "- discarded try_invoke_contract = ignored failure",
      "",
      "Sentinel checks exactly these bug classes,",
      "before you deploy."],
     "The bug classes that drain Soroban contracts are Soroban-specific. Generic linters miss them."),
    ("19 DETECTORS",
     ["SS001 missing require_auth (critical)",
      "SS014 wrong-address require_auth (critical)",
      "SS015 require_auth AFTER the mutation (high)",
      "SS017 caller-supplied token trusted (fake-token, high)",
      "SS002 token movement w/o auth · SS012 discarded try_invoke",
      "SS003 re-initialization  ·  SS007 unguarded upgrade",
      "SS016 balance/admin in temporary storage",
      "SS018 truncating cast on amount/balance (medium)",
      "SS019 ledger sequence/timestamp as randomness (medium)",
      "SS004 panic paths  ·  SS005 no extend_ttl",
      "SS006 unchecked arithmetic  ·  SS011 i128 positivity",
      "SS013 unbounded caller loops  ·  SS009/SS010 low"],
     "Nineteen deterministic detectors, including fake-token trust and ledger randomness."),
    ("DEMO: VULNERABLE VAULT",
     ["$ node src/cli.mjs scan examples/vulnerable-vault/src/lib.rs",
      "",
      "Score 0/100 (grade F) - 13 findings",
      "3 critical, 4 high, 5 medium, 1 low",
      "",
      "Verdict in the web UI:",
      '"Do not deploy - critical findings can',
      ' drain or take over this contract."',
      "",
      "Every finding: file:line + a concrete fix."],
     "The vulnerable vault scores zero, with a plain-English do-not-deploy verdict."),
    ("DEMO: SAFE VAULT + COMPARE",
     ["Same vault, hardened: auth first, init guard,",
      "TTL extension, events, amount checks.",
      "",
      "Score 88/100 (grade B) - 1 medium finding",
      "Report hash:",
      "b78952960af78c0b43a5c2ac824a70b3b6dbd52d9f20d9ff389edc0f9dcc074b",
      "",
      "One click in the live UI:",
      "Compare vulnerable vs safe - 0/100 vs 88/100"],
     "The hardened vault scores 88. The report hash is deterministic and content-bound."),
    ("LIVE IN YOUR BROWSER + CI",
     ["- Live scanner: paste or drop your own .rs,",
      "  it scans itself. Code never leaves the page.",
      "- Click a finding's line button to jump",
      "  straight to the offending code.",
      "- Filter by severity, download Markdown/JSON.",
      "",
      "CI gate:",
      "$ node src/cli.mjs scan contract.rs --fail-on high",
      "  exit 1 on high-or-worse findings"],
     "Judges can try it in thirty seconds, and teams can gate CI on it."),
    ("ON-CHAIN REGISTRY - TESTNET",
     ["Registry contract:",
      "CDR4DIHJUJ4OATLNWYIXF5P24SNENYY6ZO4BNO6NMQ7IFADQ6NX5XZ4F",
      "",
      "attest(hash, score) anchors a report",
      "verify(hash, score) -> true / false",
      "",
      "4 attestations seeded and verified live:",
      "safe-vault 88/B - official token example 76/B",
      "atomic_swap 64/C - registry self-scan 100/A"],
     "Report hashes are anchored in a Soroban registry contract on testnet. Anyone can verify."),
    ("REAL SCANS + HONEST STATUS",
     ["Scanned stellar/soroban-examples token (76/B)",
      "and atomic_swap (64/C) - docs/REAL-SCANS.md",
      "Found and fixed a false positive (SS002).",
      "Re-scanned 2026-12-30 with all 19 detectors:",
      "no new findings, scores unchanged.",
      "",
      "Tests: 19/19 JS + 2/2 Rust registry",
      "Repo: github.com/lusiana27/soroban-sentinel",
      "",
      "A first pass, not a replacement for a human audit."],
     "Real public contracts, honest limits, open source. Soroban Sentinel."),
]


def render(slide, path):
    title, lines, subtitle = slide
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 10], fill=ACCENT)
    d.text((70, 52), title, font=TITLE, fill=TEXT)
    y = 150
    for line in lines:
        if line:
            d.text((70, y), line, font=MONO, fill=BODY)
        y += 40
    d.rectangle([0, H - 92, W, H], fill=(0, 0, 0))
    # wrap subtitle to fit
    words, rows, cur = subtitle.split(), [], ""
    for w in words:
        if d.textlength(cur + " " + w, font=SUBF) > W - 140 and cur:
            rows.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    rows.append(cur)
    sy = H - 92 + (92 - len(rows) * 32) // 2
    for row in rows:
        d.text((70, sy), row, font=SUBF, fill=SUB)
        sy += 32
    img.save(path)


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs/soroban-sentinel-demo.mp4")
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        concat = []
        for i, slide in enumerate(SLIDES):
            png = td / f"slide{i}.png"
            render(slide, png)
            concat.append(f"file '{png}'\nduration 15")
        concat.append(f"file '{td}/slide{len(SLIDES) - 1}.png'")
        (td / "concat.txt").write_text("\n".join(concat) + "\n")
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0",
             "-i", str(td / "concat.txt"), "-t", "120", "-vf", "fps=30,format=yuv420p",
             "-c:v", "libx264", "-preset", "medium", "-crf", "20",
             "-movflags", "+faststart", str(out)],
            check=True,
        )
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
