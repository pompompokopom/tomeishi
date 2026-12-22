# tests/e2e/flow_fuzz.py
"""無作為に並べた操作の流れを Python 版と Rust 版の両方に通し、hook の終了コードと終了時の出力を比べる。

操作は一時リポジトリの中だけで行う。使い方: python -B -X utf8 flow_fuzz.py <流れの数> <乱数の種>
"""

from __future__ import annotations

import json
import random
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import flow_rs as f

audit, CODE = f.audit, f.audit.CODE
SMALL = "x = 1\n"
# 行数の上限は両版で仕様が違うため、超えない長さにする（flow_rs.py の shrink で確かめる）
PY = [SMALL, CODE["except_pass"], "def f(:\n", "y = 'https://api.example-service.com/v1'\n", "z = 1\n" * 20, "z = 1\n" * 30,
      CODE["except_pass"] * 2, "def test_a():\n    assert True\n", f.watch.EVIL]
JS = ["let a = 1;\n", CODE["empty_catch"], "it.skip('a', () => {});\n"]
NAMES = {"a.py": PY, "b.py": PY, "sub/c.py": PY, "test_a.py": PY, "d.js": JS, "n.txt": ["memo\n", "k='ghp_" + "a1B2" * 9 + "'\n"],
         "tool": ["#!/usr/bin/env python\n" + f.watch.EVIL, "plain\n"]}
KINDS = ["shell", "shell", "write", "write", "edit", "human", "delete", "rename", "commit", "stash", "prompt", "stop", "lost", "mcp"]


def plan(seed: int) -> list[tuple[Any, ...]]:
    """操作の並びを作る。両版で同じものを使う。"""
    rng = random.Random(seed)
    steps: list[tuple[Any, ...]] = []
    for _ in range(rng.randint(4, 9)):
        name = rng.choice(list(NAMES))
        steps.append((rng.choice(KINDS), name, rng.choice(NAMES[name]), rng.choice(list(NAMES))))
    return [*steps, ("stop",), ("stop",)]


class Rust(audit.Session):
    """Rust 版を呼ぶ模擬環境。"""

    hook = f.session_hook  # type: ignore[assignment]


def around(s: audit.Session, tool: str, given: dict[str, object], act: Any, log: list[Any], forced: bool = False) -> None:
    """操作の前後の hook を呼ぶ。forced なら、拒否されても書かれた場合の、終了時の検査を比べる。"""
    before = s.pre(tool, given)
    log.append(before)
    if before[0] == 0 or forced:
        act()
        log.append(s.post(tool, given))


def step(s: audit.Session, item: tuple[Any, ...], log: list[Any]) -> None:
    """1つの操作を行う。"""
    kind, name, text, other = item
    path, exists = s.root / name, (s.root / name).is_file()

    def write() -> None:
        s.write(name, text)

    if kind == "human":
        write()
    elif kind == "write":
        around(s, "Write", {"file_path": str(path), "content": text}, write, log, True)
    elif kind == "edit" and exists:
        old = path.read_text(encoding="utf-8")
        around(s, "Edit", {"file_path": str(path), "old_string": old, "new_string": old + text}, lambda: s.write(name, old + text), log, True)
    elif kind == "shell":
        around(s, "Bash", {"command": f"python gen.py {name}"}, write, log)
    elif kind == "mcp":
        around(s, "mcp__fs__write", {"path": str(path), "content": "x"}, write, log)
    elif kind == "lost":
        log.append(s.pre("Bash", {"command": "python gen.py"}))
        write()
    elif kind == "delete" and exists:
        around(s, "Bash", {"command": "python clean.py"}, path.unlink, log)
    elif kind == "rename" and exists and not (s.root / other).exists():
        (s.root / other).parent.mkdir(exist_ok=True)
        around(s, "Bash", {"command": f"mv {name} {other}"}, lambda: path.rename(s.root / other), log)
    elif kind == "commit":
        around(s, "Bash", {"command": "git add -A && git commit -qm w"}, lambda: (s.git("add", "-A"), s.git("commit", "--allow-empty", "-qm", "w")), log)
    elif kind == "stash":
        around(s, "Bash", {"command": "git stash"}, lambda: s.git("stash"), log)


def normal(value: Any, s: audit.Session) -> Any:
    """一時フォルダの名前、行の順番、処理系ごとに違う構文エラーの説明をそろえる。"""
    if not isinstance(value, (tuple, str)):
        return value
    code, out = value if isinstance(value, tuple) else (0, value)
    body = json.loads(out) if out.startswith("{") else {"": out}
    # 通知は行ごと、ほかの項目は構造のまま比べる
    text = body.get("systemMessage", body.get("", "")) if set(body) <= {"systemMessage", ""} else json.dumps(body, ensure_ascii=False, sort_keys=True)
    text = re.sub(re.escape(str(s.root)), "ROOT", text, flags=re.IGNORECASE)
    text = re.sub(r"[\\/]+", "/", text)
    text = re.sub(r"\[(?:CLAUDE_GATE|TOMEISHI)_DENY\] ", "", text)  # 拒否の印は、両版で名前が違う
    lines = [re.sub(r"(PY-SYNTAX-01 \S+?)(?::\d+)? .*", r"\1", line) for line in text.splitlines() if line.strip()]
    # Rust 版だけにある「検査を弱める変更」の確認と通知は、別のテスト（weaken_rs.py）で確かめる
    kept = [line for line in lines if not re.search(r"(?:TEST-WEAK|LINT-OFF|CHECK-CONF)-01", line)]
    if len(kept) < len(lines) and all("未検証・対象外の項目があります" in line for line in kept):
        kept = []
    return code, sorted(kept)


def play(seed: int, rust: bool) -> list[Any]:
    """1つの流れを通し、結果の一覧を返す。"""
    s = (Rust if rust else audit.Session)()
    s.id = f"{'rs' if rust else 'py'}-fuzz-{seed}"
    s.write("keep.txt", "x\n")
    s.write("b.py", PY[seed % 3])
    s.git("add", "-A")
    s.git("commit", "-qm", "init")
    s.prompt()
    log: list[Any] = []
    for item in plan(seed):
        if item[0] == "stop":
            log.append(s.stop())
        elif item[0] == "prompt":
            log.append(s.prompt())
        else:
            step(s, item, log)
    return [normal(v, s) for v in log]


def same_place(value: Any) -> Any:
    """同じ内容の指摘が複数あるときは、どの行を示すかが両版で違う（判定は同じ）ので、その行番号だけをそろえる。"""
    return (value[0], [re.sub(r"(PY-EXC-01 \S+?):\d+", r"\1", line) for line in value[1]]) if isinstance(value, tuple) else value


def main() -> int:
    """違いのある流れを表示する。"""
    count, first = int(sys.argv[1]), int(sys.argv[2])
    seeds = range(first, first + count)
    with ThreadPoolExecutor(6) as pool:
        rust = list(pool.map(lambda n: play(n, True), seeds))
        python = list(pool.map(lambda n: play(n, False), seeds))
    bad, locked = 0, 0
    for seed, a, b in zip(seeds, python, rust):
        if "database is locked" in str(a):
            locked += 1
        elif [same_place(v) for v in a] != [same_place(v) for v in b]:
            bad += 1
            print(f"違い 種={seed} {[(i[0], i[1], i[2][:18]) if len(i) > 1 else i[0] for i in plan(seed)]}")  # @slice-ok: 表示用
            pair = next(((x, y) for x, y in zip(a, b) if x != y), (len(a), len(b)))
            print("   py:", str(pair[0])[:500], "\n   rs:", str(pair[1])[:500])  # @slice-ok: 表示用
    stops = sum(isinstance(v, tuple) and v[0] == 2 for r in rust for v in r)
    print(f"{count}件 違い {bad}件 / Python 版のロックで比較できず {locked}件 / 差し戻し {stops}回")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
