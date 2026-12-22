// src/checks.rs
//! 完了前に実行する構文・型・関連テストの確認。道具がない・時間切れは「失敗」ではなく「未検証」にする。

use crate::lang::pick;
use crate::tr;
use crate::audit::suffix;
use crate::common::file_name;
use crate::rx;
use crate::track::git::{path_key, project_files};
use crate::track::process::{self, which};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const COMMAND_LIMIT: Duration = Duration::from_secs(40);
/// hook の制限時間（180秒）より前に自分で終える。
const TOTAL_LIMIT: Duration = Duration::from_secs(140);
const MAX_TESTS: usize = 20;
/// 1回の起動で構文を調べるファイル数。コマンドの長さの上限を超えないようにする。
const COMPILE_BATCH: usize = 50;
const MAX_NAMES: usize = 5;
const VENVS: &[&str] = &[r".venv\Scripts\python.exe", ".venv/bin/python"];
const TS_EXTS: &[&str] = &[".ts", ".tsx", ".mts", ".cts"];
const JS_EXTS: &[&str] = &[".js", ".jsx", ".mjs", ".cjs"];
const UNCHECKED: &[(&str, &str)] = &[(".rs", "Rust"), (".java", "Java"), (".kt", "Kotlin"), (".cs", "C#"), (".php", "PHP"), (".rb", "Ruby")];
/// 渡されたファイルを、実行せずに構文だけ調べる。
const COMPILE_CODE: &str = "import sys\nfor p in sys.argv[1:]:\n    try:\n        compile(open(p, 'rb').read(), p, 'exec', dont_inherit=True)\n    except (SyntaxError, ValueError) as e:\n        print(p, str(e).replace('\\n', ' '), sep='\\t')\n";
/// 本物の pytest だけを読み込んで実行するコード。引数がなければ、読み込めるかだけを調べる。
const PYTEST_CODE: &str = include_str!("checks/run_pytest.py");

rx! {
    JS_TEST_RE = r"\.(?:test|spec)\.[cm]?[jt]sx?$";
}

/// errors は差し戻し、unverified は人間への通知だけに使う。
pub struct Report {
    pub errors: Vec<String>,
    pub unverified: Vec<String>,
    started: Instant,
}

impl Report {
    /// コマンドを実行し、(終了コード, 出力) を返す。実行できなければ未検証として記録し、None を返す。
    fn run(&mut self, label: &str, program: &str, args: &[&str], cwd: &str) -> Option<(i32, String)> {
        let left = TOTAL_LIMIT.saturating_sub(self.started.elapsed());
        if left < Duration::from_secs(1) {
            self.unverified.push(tr!("{label}: 制限時間に達したため未実行", "{label}: not run, the time limit was reached"));
            return None;
        }
        let envs = [("PYTHONUTF8", "1"), ("PYTHONDONTWRITEBYTECODE", "1")];
        match process::run(program, args, cwd, &envs, left.min(COMMAND_LIMIT), process::Keep::Tail) {
            Ok(done) => Some((done.code, format!("{}{}", done.stdout, done.stderr))),
            Err(why) => {
                self.unverified.push(format!("{label}: {why}"));
                None
            }
        }
    }

    /// 失敗したら差し戻す確認。
    fn expect_ok(&mut self, label: &str, program: &str, args: &[&str], cwd: &str, failure: &str) {
        if let Some((code, out)) = self.run(label, program, args, cwd).filter(|g| g.0 != 0) {
            // pytest の5は、実行できるテストが0件だったことを表す
            if label == "pytest" && code == 5 {
                self.unverified.push(tr!("pytest: 実行できるテストが0件", "pytest: no tests to run"));
            } else {
                self.errors.push(format!("{failure}\n{}", tail(&out)));
            }
        }
    }
}

/// 末尾の20行。
fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(20)..].join("\n")
}

fn has_ext(path: &str, exts: &[&str]) -> bool {
    exts.contains(&suffix(path).as_str())
}

/// テストファイルの名前か。
fn is_test_file(path: &str) -> bool {
    let name = file_name(path).to_lowercase();
    name.starts_with("test_") || name.ends_with("_test.py") || name.ends_with("_test.go") || name.contains(".test.") || name.contains(".spec.")
}

/// path から root まで上へたどり、最初に見つかったファイルを返す。root の外にあるファイルでは探さない。
fn nearest(path: &str, root: &str, names: &[&str]) -> Option<String> {
    let (here, limit) = (path_key(path, ""), path_key(root, ""));
    let folders = Path::new(&here).parent()?.ancestors().take_while(|f| f.starts_with(&limit));
    folders.flat_map(|f| names.iter().map(move |n| f.join(n))).find(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned())
}

/// 設定ファイルごとにまとめる（1つのリポジトリに複数のプロジェクトがある場合に備える）。
fn grouped(files: &[String], root: &str, names: &[&str]) -> BTreeMap<Option<String>, Vec<String>> {
    let mut groups: BTreeMap<Option<String>, Vec<String>> = BTreeMap::new();
    for path in files {
        groups.entry(nearest(path, root, names)).or_default().push(path.clone());
    }
    groups
}

fn picked(files: &[String], test: impl Fn(&str) -> bool) -> Vec<String> {
    files.iter().filter(|f| test(f)).cloned().collect()
}

/// 実装のファイル名に対応する、同じ言語のテストのファイル名。
fn test_names(path: &str) -> Vec<String> {
    let (name, ext) = (file_name(path).to_lowercase(), suffix(path));
    let stem = name.strip_suffix(&ext).unwrap_or(&name);
    if has_ext(path, &[".py", ".pyw"]) {
        return vec![format!("test_{stem}.py"), format!("{stem}_test.py")];
    }
    if !has_ext(path, TS_EXTS) && !has_ext(path, JS_EXTS) {
        return Vec::new();
    }
    let kinds = |e: &&str| ["test", "spec"].map(|kind| format!("{stem}.{kind}{e}"));
    TS_EXTS.iter().chain(JS_EXTS).flat_map(kinds).collect()
}

fn has_test(path: &str, tests: &[String]) -> bool {
    if path.ends_with(".go") {
        // Go のテストは、同じフォルダの *_test.go がまとめて対象になる
        let entries = Path::new(path).parent().and_then(|p| fs::read_dir(p).ok());
        return entries.into_iter().flatten().flatten().any(|e| e.file_name().to_string_lossy().ends_with("_test.go"));
    }
    let names = test_names(path);
    tests.iter().any(|t| names.contains(&file_name(t).to_lowercase()))
}

/// 変更したテストと、変更した実装に名前が対応する、同じ言語の既存のテスト。
fn related_tests(files: &[String], root: &str, listed: impl Fn(&str) -> Vec<String>) -> Vec<String> {
    let names: BTreeSet<String> = files.iter().filter(|f| !is_test_file(f)).flat_map(|f| test_names(f)).collect();
    let mut found = picked(files, is_test_file);
    if !names.is_empty() {
        let near = listed(root).into_iter().filter(|p| names.contains(&file_name(p).to_lowercase())).map(|p| path_key(&p, root));
        for path in near {
            if !found.contains(&path) {
                found.push(path);
            }
        }
    }
    found
}

/// ファイルに近い仮想環境の Python。なければ PATH にあるもの。構文とテストで同じものを使う。
fn python_for(venv: Option<String>) -> String {
    venv.or_else(|| which("python")).or_else(|| which("python3")).unwrap_or_else(|| "python".to_string())
}

fn check_syntax(files: &[String], root: &str, report: &mut Report) {
    for (venv, group) in grouped(files, root, VENVS) {
        compile_all(&python_for(venv), &group, root, report);
    }
}

fn compile_all(python: &str, files: &[String], root: &str, report: &mut Report) {
    for batch in files.chunks(COMPILE_BATCH) {
        let args: Vec<&str> = ["-I", "-B", "-X", "utf8", "-c", COMPILE_CODE].into_iter().chain(batch.iter().map(String::as_str)).collect();
        let Some((code, out)) = report.run(pick("Python の構文", "Python syntax"), python, &args, root) else { return };
        if code != 0 {
            report.unverified.push(tr!("Python の構文: python を実行できず、簡易の確認だけを行った", "Python syntax: python could not run, so only a basic check was done"));
            return;
        }
        for (path, why) in out.lines().filter_map(|l| l.split_once('\t')) {
            report.errors.push(tr!("PY-SYNTAX-01 {path}: {why} → 構文を直す", "PY-SYNTAX-01 {path}: {why} → Fix the syntax"));
        }
    }
}

fn check_python(files: &[String], tests: &[String], root: &str, report: &mut Report) {
    let own = picked(files, |f| has_ext(f, &[".py", ".pyw"]));
    if !own.is_empty() {
        check_syntax(&own, root, report);
        if let Some(ruff) = which("ruff") {
            let args: Vec<&str> = ["check", "--no-cache", "--select", "F821", "--output-format", "concise"].into_iter().chain(own.iter().map(String::as_str)).collect();
            report.expect_ok("ruff", &ruff, &args, root, pick("PY-NAME-01 未定義の名前 → import か定義を加える", "PY-NAME-01 Undefined name → Add an import or a definition"));
        }
    }
    let mut py_tests = picked(tests, |t| t.ends_with(".py"));
    if py_tests.len() > MAX_TESTS {
        report.unverified.push(tr!("pytest: 上限を超えた {}件は未実行", "pytest: {} over the limit were not run", py_tests.len() - MAX_TESTS));
        py_tests.truncate(MAX_TESTS);
    }
    for (python, group) in grouped(&py_tests, root, VENVS) {
        run_pytest(&python_for(python), &group, root, report);
    }
}

fn run_pytest(python: &str, tests: &[String], root: &str, report: &mut Report) {
    let Some((code, _)) = report.run("pytest", python, &["-c", PYTEST_CODE], root) else { return };
    if code != 0 {
        report.unverified.push(tr!("pytest: 未導入のため {}件のテストを実行していない", "pytest: not installed, so {} test file(s) were not run", tests.len()));
        return;
    }
    let args: Vec<&str> = ["-c", PYTEST_CODE, "-q", "--tb=short", "-p", "no:cacheprovider"].into_iter().chain(tests.iter().map(String::as_str)).collect();
    report.expect_ok("pytest", python, &args, root, pick("TEST-01 Python のテストが失敗 → 期待値ではなく実装を直す", "TEST-01 Python tests failed → Fix the implementation, not the expected values"));
}

fn run_node_tool(name: &str, args: &[&str], base: &str, root: &str, report: &mut Report) {
    let inside = Path::new(base).join("x").to_string_lossy().into_owned();
    let bins = [format!("node_modules/.bin/{name}.cmd"), format!("node_modules/.bin/{name}")];
    let names: Vec<&str> = bins.iter().map(String::as_str).skip(usize::from(!cfg!(windows))).collect();
    match nearest(&inside, root, &names) {
        None => report.unverified.push(tr!("{name}: 未導入のため未実行", "{name}: not installed, so not run")),
        Some(tool) => report.expect_ok(name, &tool, args, base, &tr!("TS-01 {name} が失敗 → 表示された箇所を直す", "TS-01 {name} failed → Fix the reported lines")),
    }
}

fn folder_of(config: &str) -> String {
    Path::new(config).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
}

fn check_typescript(files: &[String], tests: &[String], root: &str, report: &mut Report) {
    for config in grouped(&picked(files, |f| has_ext(f, TS_EXTS)), root, &["tsconfig.json"]).into_keys() {
        match config {
            None => report.unverified.push(tr!("tsc: tsconfig.json がないため未実行", "tsc: not run, there is no tsconfig.json")),
            Some(path) => run_node_tool("tsc", &["--noEmit", "--pretty", "false"], &folder_of(&path), root, report),
        }
    }
    for (config, group) in grouped(&picked(tests, |t| JS_TEST_RE.is_match(t)), root, &["package.json"]) {
        let base = config.map_or_else(|| path_key(root, ""), |c| folder_of(&c));
        // vitest は / 区切りの、設定からの相対パスで照合する
        let names: Vec<String> = group.iter().map(|t| Path::new(t).strip_prefix(&base).map_or(t.clone(), |p| p.to_string_lossy().into_owned()).replace('\\', "/")).collect();
        let args: Vec<&str> = std::iter::once("run").chain(names.iter().map(String::as_str)).collect();
        run_node_tool("vitest", &args, &base, root, report);
    }
}

fn check_go(files: &[String], root: &str, report: &mut Report) {
    for module in grouped(&picked(files, |f| f.ends_with(".go")), root, &["go.mod"]).into_keys() {
        let (Some(module), Some(go)) = (module, which("go")) else {
            report.unverified.push(tr!("Go: go.mod または go コマンドがないため未実行", "Go: not run, go.mod or the go command is missing"));
            continue;
        };
        for action in ["vet", "test"] {
            report.expect_ok(&format!("go {action}"), &go, &[action, "./..."], &folder_of(&module), &tr!("GO-01 go {action} が失敗 → 表示された箇所を直す", "GO-01 go {action} failed → Fix the reported lines"));
        }
    }
}

/// 変更したファイルに対して、使える道具で構文・型・テストを確認する。
pub fn check_files(files: &[String], root: &str) -> Report {
    let mut report = Report { errors: Vec::new(), unverified: Vec::new(), started: Instant::now() };
    let tests = related_tests(files, root, project_files);
    check_python(files, &tests, root, &mut report);
    check_typescript(files, &tests, root, &mut report);
    check_go(files, root, &mut report);
    let others: BTreeSet<&str> = UNCHECKED.iter().filter(|(ext, _)| files.iter().any(|f| has_ext(f, &[ext]))).map(|(_, name)| *name).collect();
    if !others.is_empty() {
        report.unverified.push(tr!("{}: 構文とテストの自動確認に未対応", "{}: automatic syntax and test checks are not supported", others.into_iter().collect::<Vec<_>>().join(pick("・", ","))));
    }
    let implemented = picked(files, |f| (has_ext(f, &[".py", ".go"]) || has_ext(f, TS_EXTS)) && !is_test_file(f));
    // Git が無視する使い捨てのファイルには、テストを求めない
    let listed: BTreeSet<String> = if implemented.is_empty() { BTreeSet::new() } else { project_files(root).iter().map(|p| path_key(p, root)).collect() };
    let kept = |f: &&String| listed.is_empty() || listed.contains(*f);
    let alone: Vec<&str> = implemented.iter().filter(kept).filter(|f| !has_test(f, &tests)).map(|f| file_name(f)).collect();
    if !alone.is_empty() {
        let shown = alone.iter().take(MAX_NAMES).copied().collect::<Vec<_>>().join(pick("、", ","));
        let more = if alone.len() > MAX_NAMES { pick(" など", ", ...") } else { "" };
        report.unverified.push(tr!("実装 {}件に対応するテストが見つからない（{shown}{more}）", "No tests found for {} source file(s) ({shown}{more})", alone.len()));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Python 版の nearest と related のテストと同じ内容。
    #[test]
    fn stays_inside_the_project_and_the_language() {
        let base = std::env::temp_dir().join(format!("gate-checks-{}", std::process::id()));
        let at = |name: &str| base.join(name).to_string_lossy().into_owned();
        for folder in ["r", "o"] {
            fs::create_dir_all(base.join(folder)).expect("作業フォルダ");
        }
        for name in ["tsconfig.json", "o/a.ts", "r/sum.go", "r/sum_test.go", "r/tsconfig.json"] {
            fs::write(base.join(name), "").expect("見本");
        }
        assert_eq!(nearest(&at("o/a.ts"), &at("r"), &["tsconfig.json"]), None);
        assert!(nearest(&at("r/x/a.ts"), &at("r"), &["tsconfig.json"]).is_some());
        let listed = |_: &str| vec!["web/auth.test.ts".to_string(), "api/test_auth.py".to_string()];
        assert_eq!(related_tests(&[at("r/auth.py")], &at("r"), listed).len(), 1);
        assert!(has_test(&at("r/sum.go"), &[]));
        assert!(has_test("one.py", &["test_one.py".to_string()]) && !has_test("two.py", &["test_one.py".to_string()]));
        let _ = fs::remove_dir_all(base);
    }
}
