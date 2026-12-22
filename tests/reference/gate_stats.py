# tests/reference/gate_stats.py
"""ゲートの判定ログを集計して、誤検知・確認の多い規則を見つける（利用者が端末で実行する）。

使い方: python -X utf8 gate_stats.py [--days 7] [--top 10]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.append(str(Path(__file__).resolve().parent))  # -I（隔離モード）でも同じフォルダの auto_mode を読めるようにする
from auto_mode import state_dir  # noqa: E402

EVENT_LOG = "gate-events.log"
AUTO_LOG = "auto-approvals.log"
SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
FREQUENT_MIN = 5  # この回数以上は「頻出」として見直し候補に出す


def load_records(path: Path, since: float) -> list[dict[str, Any]]:
    """JSON Lines を読み、期間内のレコードだけ返す。壊れた行は件数を数えて stderr に出す。"""
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    broken = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rec = json.loads(line)
            stamp = time.mktime(time.strptime(rec["time"], "%Y-%m-%dT%H:%M:%S"))
        except (ValueError, KeyError, TypeError):
            broken += 1
            continue
        if stamp >= since:
            records.append(rec)
    if broken:
        sys.stderr.write(f"[gate_stats] {path.name}: 読めない行を {broken} 件スキップしました\n")
    return records


def fingerprint(rec: dict[str, Any]) -> str:
    """同じ種類の操作をまとめるための短い識別子（シェルは先頭語、他は tool 名）。"""
    tool = str(rec.get("tool", ""))
    if tool in SHELL_TOOLS:
        detail = str(rec.get("detail", "")).removeprefix("command=").split()
        return f"{tool}:{detail[0].lower() if detail else '(空)'}"
    return tool or "(不明)"


def print_top(title: str, counter: Counter[str], top: int) -> None:
    print(f"\n[{title}]")
    if not counter:
        print("  （なし）")
    for key, count in counter.most_common(top):
        mark = "  ← 頻出（誤検知の可能性。内容を確認）" if count >= FREQUENT_MIN else ""
        print(f"  {count:>4}  {key}{mark}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="ゲート判定ログの集計")
    parser.add_argument("--days", type=int, default=7, help="集計する日数（既定 7）")
    parser.add_argument("--top", type=int, default=10, help="上位の表示件数（既定 10）")
    args = parser.parse_args(argv[1:])
    if args.days < 1 or args.top < 1:
        sys.stderr.write("--days と --top は 1 以上を指定してください\n")
        return 2
    since = time.time() - args.days * 86400
    events = load_records(state_dir() / EVENT_LOG, since)
    autos = load_records(state_dir() / AUTO_LOG, since)
    by_decision = Counter(str(r.get("decision")) for r in events)
    print(f"期間: 直近{args.days}日 / deny {by_decision['deny']} / ask {by_decision['ask']} / "
          f"error {by_decision['error']} / [Auto]自動承認 {len(autos)}")
    for decision in ("deny", "ask", "error"):
        reasons = Counter(str(r.get("reason")) for r in events if r.get("decision") == decision)
        print_top(f"{decision} の理由", reasons, args.top)
    ask_ops = Counter(fingerprint(r) for r in events if r.get("decision") == "ask")
    print_top("確認（ask）が多い操作", ask_ops, args.top)
    deny_ops = Counter(fingerprint(r) for r in events if r.get("decision") == "deny")
    print_top("拒否（deny）が多い操作", deny_ops, args.top)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
