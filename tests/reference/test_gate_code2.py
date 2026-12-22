# tests/reference/test_gate_code2.py
"""3者の監査で見つかった、コード監査の回帰テスト。(ファイル名, コード, 期待する規則)。空文字は指摘なし。

使い方: python -B -X utf8 test_gate_code2.py
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile

HOOKS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HOOKS))
os.environ["CLAUDE_AUTO_STATE_DIR"] = tempfile.mkdtemp(prefix="gate-code2-")
from ast_quality_guard import collect_findings  # noqa: E402

T = "try:\n    f()\n"
G = "def g():\n    try:\n        f()\n    "
TOKEN = "a1B2" * 9
DYN = [
    "import os, operator\noperator.attrgetter('system')(os)('x')\n", "import os, operator\noperator.methodcaller('system', 'x')(os)\n",
    "import os, inspect\ninspect.getattr_static(os, 'system')('x')\n", "import importlib\ndef f(n):\n    importlib.import_module(n).system('x')\n",
    "from os import *\nsystem('x')\n", "import os.path as p\np.os.system('x')\n", "import os\na, b = os, 1\na.system('x')\n", "import os\n(o := os).system('x')\n",
    "import os\ndef g():\n    return os\ng().system('x')\n", "import os\nclass A:\n    m = os\nA.m.system('x')\n", "import os\ns = 'sys'\ns += 'tem'\ngetattr(os, s)('x')\n",
    "__builtins__.eval('1')\n", "().__class__.__base__.__subclasses__()\n",
]
SHELLS = [
    "import subprocess\nkw = {'shell': True}\nsubprocess.run('x', **kw)\n", "import subprocess\nkw = dict(shell=True)\nsubprocess.run('x', **kw)\n",
    "from subprocess import *\nrun('x', shell=True)\n", "import subprocess, functools\nfunctools.partial(subprocess.run, shell=True)('x')\n",
    "import asyncio\nasync def m(c):\n    await asyncio.create_subprocess_shell(c)\n",
]
RISKS = [
    "import subprocess\ndef m(c):\n    subprocess.run(['sh', '-c', c])\n", "import subprocess\ndef m(c):\n    subprocess.run(['cmd', '/c', c])\n",
    "import os\nos.execvp('sh', ['sh', '-c', c])\n", "import os\nos.spawnl(os.P_WAIT, '/bin/sh', 'sh', '-c', c)\n", "import runpy\nrunpy.run_path(p)\n",
    "import code\ncode.InteractiveInterpreter().runsource(s)\n", "import shelve\nshelve.open(p)\n", "import pandas as pd\npd.read_pickle(p)\n", "import joblib\njoblib.load(p)\n",
]
SWALLOW = [
    T + "except Exception as e:\n    str(e)\n", T + "except Exception as e:\n    _ = e\n", T + "except Exception as e:\n    del e\n", T + "except Exception:\n    login()\n",
    G + "except Exception:\n        self.catalog()\n", G + "except Exception:\n        return write()\n", G + "except Exception:\n        def h():\n            raise\n",
    "E = (Exception,)\n" + T + "except E:\n    x = 1\n", "def g():\n    try:\n        return f()\n    finally:\n        return None\n",
]
HANDLED = [
    T + "except Exception:\n    result.set_failed()\n", T + "except Exception as e:\n    last_error = e\n", G + "except Exception as e:\n        return Err(e)\n",
    T + "except Exception as e:\n    self.log_failure(e)\n", T + "except Exception:\n    sys.stderr.write('x')\n", T + "except Exception as e:\n    errors['x'] = str(e)\n",
    T + "except Exception as e:\n    print(f'x: {e}')\n", T + "finally:\n    close()\n",
]
SKIPS = [
    "import pytest\npytestmark = pytest.mark.skip\ndef test_a():\n    assert f()\n", "import pytest as p\n@p.mark.skip\ndef test_a():\n    assert f()\n",
    "from pytest import mark\n@mark.skip\ndef test_a():\n    assert f()\n", "import unittest\nclass A(unittest.TestCase):\n    def test_a(self):\n        self.skipTest('x')\n",
    "from unittest import skip\n@skip('x')\ndef test_a():\n    assert f()\n", "import pytest\npytest.importorskip('x')\n", "import unittest\nraise unittest.SkipTest('x')\n",
    "def test_a():\n    return\n    assert f()\n", "def test_a():\n    assert True\n",
]
JS_SKIPS = [
    "xit('a', () => { run(); });\n", "xdescribe('a', () => { run(); });\n", "fit('a', () => { run(); });\n", "it.skip.each([1])('a', () => { run(); });\n", "test.todo('a');\n",
    "it['skip']('a', () => { run(); });\n", "it.skipIf(true)('a', () => { run(); });\n", "test.concurrent.only('a', () => { run(); });\n", "it.fails('a', () => { run(); });\n",
]
XSS = ["el['inner' + 'HTML'] = v;\n", "$(x).html(v);\n", "el.setHTMLUnsafe(v);\n", "frame.srcdoc = v;\n", "Object.assign(el, { innerHTML: v });\n"]
JS_OK = [
    "// el.innerHTML = v は使わない\nel.textContent = v;\n", "/* 例: document.write(x) */\nrun();\n", "interface P { innerHTML: string }\n", "const msg = 'catch (e) {} は禁止';\n",
    "model.fit(x);\n", "const u = 'https://a.example.com/x';\n", "retrieval(x);\n", "obj.evaluate(x);\n",
]
# 別名を最後までたどれるものは、動的アクセスではなく、危険な API そのものとして拒否する
TRACED = {DYN[i] for i in (4, 6, 7, 8, 9)}
CASES: list[tuple[str, str, str]] = [
    *(("a.py", c, "PY-EXEC-01" if c in TRACED else "PY-DYN") for c in DYN), *(("a.py", c, "PY-EXEC-01") for c in SHELLS), *(("a.py", c, "PY-RISK-01") for c in RISKS),
    *(("a.py", c, "PY-EXC-01") for c in SWALLOW), *(("a.py", c, "") for c in HANDLED), *(("test_a.py", c, "TEST-SKIP-01") for c in SKIPS),
    *(("a.test.ts", c, "TEST-SKIP-01") for c in JS_SKIPS), *(("a.js", c, "WEB-XSS-01") for c in XSS), *(("a.ts", c, "") for c in JS_OK),
    ("a_test.go", "func TestA(t *testing.T) { t.SkipNow() }\n", "TEST-SKIP-01"), ("a.rs", "#[ignore]\n#[test]\nfn a() {}\n", "TEST-SKIP-01"),
    ("a.js", "eval(code);\n", "WEB-EXEC-01"), ("a.js", "new Function(code)();\n", "WEB-EXEC-01"), ("a.js", "setTimeout('run()', 10);\n", "WEB-EXEC-01"),
    ("a.js", "const x = require('child_process').exec(cmd);\n", "WEB-EXEC-01"), ("a.js", "try { f(); } catch (e) { ; }\n", "WEB-EXC-01"),
    ("a.js", "const s = document.createElement('script'); s.src = 'https://cdn.example.com/a.js';\n", "WEB-CDN-01"),
    ("a.js", "const r = /[/*]/; el.inner" "HTML = x;\n", "WEB-XSS-01"), ("a.js", "const n = a / b; // c\nconst r = /x{}/;\n", ""),
    ("a.html", "<link rel=\"preconnect\" href=\"https://x.example.com\">\n", ""), ("a.html", "<!-- <script src=\"https://cdn.example.com/a.js\"></script> -->\n", ""),
    ("a.html", "<!-- x --><script src=\"//cdn.example.com/a.js\"></script>\n", "WEB-CDN-01"),
    ("a.py", "def f():\n    pass\n    pass\n", "PY-STUB-01"), ("a.py", "def f():\n    return\n", "PY-STUB-01"),
    ("a.py", "class B:\n    def f(self):\n        raise NotImplementedError\n\n\nclass C(B):\n    def f(self):\n        return 1\n", ""),
    ("a.py", "KEY = 'AKIA" + "IOSFODNN7EXAMPLE'\n", ""), ("a.py", "KEY = 'sk-" + "x" * 40 + "'\n", ""), ("a.py", "K = 'ghp_' + '" + TOKEN + "'\n", "SEC-KEY-01"),
    ("a.md", "ghp_" + TOKEN + "\n", "SEC-KEY-01"), ("a.py", "URL = 'postgres://bob:Tr0ub4dor9@db/x'\n", "SEC-KEY-01"), ("a.py", "URL = 'postgres://user:password@localhost/x'\n", ""),
    ("a.yml", "slack: https://hooks.slack.com/services/T0001/B0001/" + "Xx1" * 8 + "\n", "SEC-KEY-01"),
    ("tool", "#!/usr/bin/env python\n" + T + "except ValueError:\n    pass\n", "PY-EXC-01"),
    ("a.py", "class R:\n    @classmethod\n    def all(cls):\n        return cls.__subclasses__()\n", ""),
]


def main() -> int:
    """見本ごとに、期待する規則だけが出るかを調べる。"""
    wrong = []
    for name, code, want in CASES:
        rules = sorted({f.rule for f in collect_findings(name, code)})
        if bool(rules) != bool(want) or any(not r.startswith(want) for r in rules):
            wrong.append(f"want={want or 'なし'} got={rules}: {name} {code!r}")
    print(f"{'FAIL' if wrong else 'PASS'} test_gate_code2 不一致 {len(wrong)}/{len(CASES)}")
    print("\n".join(wrong))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
