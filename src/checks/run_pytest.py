"""本物の pytest だけを読み込んで実行する。引数がなければ、読み込めるかだけを調べる。

作業フォルダを検索先の最後に回し、同じ名前のファイルが本物の代わりに読み込まれないようにする。
失敗した件数は自分で数え、conftest.py が終了コードを変えても見逃さない。
"""
import os
import sys

sys.path[:] = [p for p in sys.path if p not in ("", os.getcwd())]
import pytest  # noqa: E402


class Count:
    """失敗の数。"""

    failed = 0

    def pytest_runtest_logreport(self, report):
        """テストごとの結果。"""
        self.failed += bool(report.failed)

    def pytest_collectreport(self, report):
        """読み込みの結果。"""
        self.failed += bool(report.failed)


if len(sys.argv) > 1:
    sys.path.append(os.getcwd())
    count = Count()
    code = int(pytest.main(sys.argv[1:], plugins=[count]))
    sys.exit(code or (1 if count.failed else 0))
