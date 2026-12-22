// src/audit/weaken.rs
//! テストや検査を弱める変更。正当な場合もあるため、拒否はせず人間に確認する。
//!
//! 編集前と比べ、消えた・変わった・増えたものだけを対象にする。

use crate::tr;
use super::suffix;
use super::types::{split_lines, squash};
use crate::common::{check_cage, file_name};
use crate::rx;
use serde_json::Value;
use std::collections::HashMap;

rx! {
    TEST_FILE_RE = r"(?i)(?:^|/)(?:test_[^/]*|[^/]*_test\.(?:py|go|rs)|[^/]*\.(?:test|spec)\.[^/]*)$|/(?:tests?|__tests__)/";
    ASSERT_RE = r"^\s*(?:(?:self\.)?assert\w*\b|debug_assert\w*!)|\bexpect\s*\(|\bpytest\.raises\b|\.should\b|\bt\.(?:Error|Fatal)f?\(|\brequire\.\w+\(t\b|\bassert\.\w+\(";
    LINT_OFF_RE = r"(?i)#\s*(?:noqa\b|type:\s*ignore|pylint:\s*disable|pyright:\s*(?:ignore|basic)|nosec\b|pragma:\s*no\s*cover|ruff:\s*noqa|mypy:\s*ignore)|\beslint-disable|@ts-(?:ignore|nocheck|expect-error)|\bbiome-ignore\b|//\s*nolint|#!?\[allow\(|@SuppressWarnings|#pragma\s+warning\s+disable";
    // 検査だけに使う設定
    CHECK_FILE_RE = r"(?i)/(?:pytest\.ini|tox\.ini|\.coveragerc|\.flake8|\.pylintrc|mypy\.ini|pyrightconfig\.json|\.?ruff\.toml|clippy\.toml|\.?eslint(?:rc[^/]*|\.config\.[^/]+)|biome\.jsonc?|(?:jest|vitest|playwright|cypress)\.config\.[^/]+|\.pre-commit-config\.yaml|\.gitlab-ci\.yml|azure-pipelines\.yml|conftest\.py)$|/\.github/workflows/[^/]+$|/tsconfig[^/]*\.json$";
    // 新しく作る設定では、検査を緩める内容だけを対象にする
    RELAXED_RE = r#"(?im)--(?:ignore|deselect)\b|\bcontinue-on-error\s*:\s*true|\|\|\s*(?:true|exit 0)\b|\bexitstatus\b|\bcollect_ignore|\bpytest_(?:collection_modifyitems|runtest_makereport|sessionfinish)\b|ignore\s*=\s*\[\s*["']ALL|"strict"\s*:\s*false|\bignore_errors\s*=\s*true|--passWithNoTests|^script:[^=\n]*=(?:exit 0|true|:|echo [^&|\n]*)$"#;
    TOOL_SECTION_RE = r"(?i)^\s*\[+(?:tool\.(?:pytest|ruff|mypy|coverage|pylint|pyright|flake8|bandit)|lints|(?:tool:)?pytest|mypy|flake8|coverage)\b";
    CHECK_SCRIPT_RE = r"(?i)test|lint|check|type|verify|ci\b|audit";
    // 検査の道具や標準の部品と同じ名前で、本物の代わりに読み込まれるファイル
    SHADOW_RE = r"(?i)/(?:_?pytest|pluggy|unittest|coverage|ruff|mypy|sitecustomize|usercustomize)(?:\.py|/__init__\.py)$";
}

pub fn is_test_path(path: &str) -> bool {
    TEST_FILE_RE.is_match(&path.replace('\\', "/"))
}

fn counted(lines: impl Iterator<Item = String>) -> HashMap<String, usize> {
    let mut found = HashMap::new();
    lines.for_each(|l| *found.entry(l).or_default() += 1);
    found
}

/// 編集後に消えたか、変わった検証の数。
fn lost_asserts(before: &str, after: &str) -> usize {
    let asserts = |text: &str| counted(split_lines(text).into_iter().filter(|l| ASSERT_RE.is_match(l)).map(squash));
    let new = asserts(after);
    asserts(before).iter().map(|(line, n)| n.saturating_sub(new.get(line).copied().unwrap_or(0))).sum()
}

/// 検査の設定に当たる部分。関係のない項目の変更では確認しない。
fn check_part(name: &str, text: &str) -> String {
    if name == "package.json" {
        let data: Value = serde_json::from_str(text).unwrap_or_default();
        let scripts = data.get("scripts").and_then(Value::as_object).cloned().unwrap_or_default();
        return scripts.iter().filter(|(k, _)| CHECK_SCRIPT_RE.is_match(k)).map(|(k, v)| format!("script:{k}={}\n", v.as_str().unwrap_or(""))).collect();
    }
    let mut inside = false;
    let mut found = String::new();
    for line in split_lines(text) {
        if line.trim_start().starts_with('[') {
            inside = TOOL_SECTION_RE.is_match(line);
        }
        if inside && !line.trim().is_empty() {
            found += &format!("{}\n", squash(line));
        }
    }
    found
}

/// 検査の設定を変えるか。新しい設定では、緩める内容だけを対象にする。
fn changes_checks(slashed: &str, before: &str, after: &str) -> bool {
    let name = file_name(slashed).to_lowercase();
    if matches!(name.as_str(), "package.json" | "pyproject.toml" | "setup.cfg" | "cargo.toml") {
        let (old, new) = (check_part(&name, before), check_part(&name, after));
        return if old.is_empty() { RELAXED_RE.is_match(&new) } else { old != new };
    }
    if !CHECK_FILE_RE.is_match(slashed) {
        return false;
    }
    if before.trim().is_empty() || name == "conftest.py" {
        return RELAXED_RE.all(after).len() > RELAXED_RE.all(before).len();
    }
    squash(before) != squash(after)
}

/// 弱めている点の説明。なければ空。
pub fn weakened(path: &str, before: &str, after: &str) -> Vec<String> {
    let slashed = format!("/{}", path.replace('\\', "/").trim_start_matches('/'));
    let mut found = Vec::new();
    let lost = if is_test_path(&slashed) { lost_asserts(before, after) } else { 0 };
    if lost > 0 {
        found.push(tr!("TEST-WEAK-01 {path}: 既存の検証 {lost}件が消えるか変わる → 変える理由と、仕様の根拠を示して承認を得る", "TEST-WEAK-01 {path}: {lost} existing assertion(s) would be removed or changed → Explain why, cite the specification, and get approval"));
    }
    let extra = LINT_OFF_RE.all(after).len().saturating_sub(LINT_OFF_RE.all(before).len());
    if extra > 0 && !matches!(suffix(path).as_str(), ".md" | ".txt" | ".json") {
        found.push(tr!("LINT-OFF-01 {path}: 検査を無効にするコメントが {extra}件増える → 指摘の原因を直すか、理由を示して承認を得る", "LINT-OFF-01 {path}: {extra} more comment(s) that turn checks off → Fix the cause, or explain why and get approval"));
    }
    if changes_checks(&slashed, before, after) {
        found.push(tr!("CHECK-CONF-01 {path}: テスト・Linter・CI の設定の変更 → 変更内容と理由を示して承認を得る", "CHECK-CONF-01 {path}: Changing test, linter or CI settings → Show the change and reason, then get approval"));
    }
    if before.is_empty() && SHADOW_RE.is_match(&slashed) {
        found.push(tr!("CHECK-CONF-01 {path}: 検査の道具と同じ名前のファイル → 別の名前にする", "CHECK-CONF-01 {path}: File named like a checking tool → Use another name"));
    }
    found
}

/// テストを変えてはいけない役割で、テストが変わったか。
pub fn breaks_cage(path: &str) -> Option<String> {
    check_cage(&format!("/{}", path.replace('\\', "/").to_lowercase()), path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST: &str = "def test_a():\n    assert f(1) == 2\n    assert f(2) == 3\n";

    #[test]
    fn asks_only_when_checks_get_weaker() {
        let count = |path: &str, before: &str, after: &str| weakened(path, before, after).len();
        for (path, before, after) in [
            ("tests/test_a.py", TEST, "def test_a():\n    assert f(1) == 2\n"),
            ("tests/test_a.py", TEST, "def test_a():\n    assert f(1) == 9\n    assert f(2) == 3\n"),
            ("a.py", "import os\n", "import os  # noqa\n"),
            ("a.ts", "", "// @ts-ignore\nlet a = 1;\n"),
            ("package.json", r#"{"scripts":{"test":"vitest"}}"#, r#"{"scripts":{"test":"exit 0"}}"#),
            ("package.json", "", r#"{"scripts":{"test":"exit 0"}}"#),
            ("pyproject.toml", "", "[tool.pytest.ini_options]\naddopts = '--ignore=tests'\n"),
            (".github/workflows/ci.yml", "on: push\n", "on: workflow_dispatch\n"),
            ("conftest.py", "", "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n"),
            ("pytest.py", "", "x = 1\n"),
        ] {
            assert_eq!(count(path, before, after), 1, "{path}");
        }
        for (path, before, after) in [
            ("tests/test_a.py", TEST, &format!("{TEST}    assert f(3) == 4\n") as &str),
            ("a.py", "import os  # noqa\n", "import os  # noqa\nx = 1\n"),
            ("package.json", r#"{"scripts":{"test":"vitest"}}"#, r#"{"scripts":{"test":"vitest","dev":"vite"},"version":"2"}"#),
            ("pyproject.toml", "[project]\nversion = '1'\n[tool.ruff]\nline-length = 9\n", "[project]\nversion = '2'\n[tool.ruff]\nline-length = 9\n"),
            ("conftest.py", "", "import pytest\n\n\n@pytest.fixture\ndef db():\n    return 1\n"),
            ("docs/a.md", "", "eslint-disable の説明\n"),
        ] {
            assert_eq!(count(path, before, after), 0, "{path}");
        }
    }
}
