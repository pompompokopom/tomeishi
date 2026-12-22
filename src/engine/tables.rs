// src/engine/tables.rs
//! 機密名・難読化・危険な操作の正規表現の表。Python 版の表と同じ内容にそろえる。

use super::rx::Rx;
use super::labels::*;
use crate::rx;
use once_cell::sync::Lazy;

rx! {
    STRONG_TOKEN_RE = r"(?i)(?<![\w.])(\.env(?:[.\-_][\w.\-]*)?|\.envrc|[\w.\-]{1,255}\.(?:pem|p12|pfx|jks|keystore|kdbx)|id_(?:rsa|dsa|ecdsa|ed25519)[\w.]*|\.(?:netrc|pgpass|npmrc|pypirc|git-credentials)|credentials?\.(?:json|ya?ml|xml|ini|txt|csv)|\.ssh|\.aws|\.gnupg|\.kube)(?![\w])";
    WEAK_TOKEN_RE = r"(?i)(?<![\w.])([\w\-]{1,255}\.(?:env|key)|secrets)(?![\w.(\[])";
    DOT_GLOB_RE = r"(?:^|[\s/\\=:(])(\.[\w\-]{0,255}[*?\[{][^\s;&|]{0,1000})";
    WORD_RE = r"[^\s;&|<>()]+";
    UNSURE_WORD_RE = r"[$%`\x01]";
    OBFUSCATION_RE = r"(?i)(\bbase64\s+(?:-d|--decode)\b|\bxxd\s+-r\b|\bfrombase64string\b|\[char\]\s*\d|\beval\s+|\bexec\s*\(|\bInvoke-Expression\b|\biex\b|\$IFS\b)";
    // 構文を解釈できなかったときだけ使う
    BACKTICK_RE = r"`[^`]+`";
    DYNAMIC_READ_RE = r#"(?i)(?:open|read_text|readfilesync|readfile|get-content|gc)\b[^;|&]*?(?:['"]\s*\+\s*['"]|['"]\s*-f\s*['"]|\bchr\(|\.join\(|\.format\()"#;
    ESCAPE_RE = r"\\x([0-9a-fA-F]{2})|\\0?([0-7]{3})|\\u([0-9a-fA-F]{4})";
    PROTECTED_MENTION_RE = r"(?i)\.claude/(?:hooks|settings)|\.(?:codex|agents|gemini(?:/config)?)/hooks|\.githooks|\b(?:guard|pre_tool_guard|verify_gate|ast_quality_guard)\.py\b|disableallhooks|managed-settings|\.git/hooks|core\.hookspath|claude~\d|\.claude/state|auto_mode";
    GATE_NAME_RE = r"(?i)\bhooks\b|settings(?:\.local)?\.json";
    HOME_HINT_RE = r"(?i)~|\$\{?home\}?|%userprofile%|userprofile|home\(\)|expanduser|\.claude|\.cl[*?\[]|claude~\d";
    WRITE_HINT_RE = r"(?i)>|\s-i\b|--in-place|\b(?:mv|cp|rm|sed|tee|python|pwsh|powershell|set-content|add-content|out-file|new-item|copy-item|move-item|remove-item|write_text|write_bytes|open)\b";
    RULES_PATH_RE = r"(?i)\.claude/(?:claude\.md|rules/)";
    HARMLESS_REDIRECT_RE = r"\d?>>?\s*/dev/null|\d?>&\d";
    SEGMENT_RE = r"&&|\|\||;|\|";
    POWERSHELL_NAME_RE = r"(?i)\b(?:powershell|pwsh)\b";
    PS_RECURSE_RE = r"(?i)\b(?:remove-item|ri|rm|rmdir|rd|del|erase)\b.*\s-r(?:e(?:c(?:u(?:r(?:se?)?)?)?)?)?\b";
    BASH_NUL_RE = r"(?i)\d?>\s*nul\b";
    PIP_INSTALL_RE = r"(?i)(?<!uv\s)\bpip[\d.]*(?:\.exe)?\b(?:\s+-\S+)*\s+install\b|-m\s+pip\b(?:\s+-\S+)*\s+install\b";
    VENV_PIP_RE = r#"(?i)venv[\\/](?:scripts|bin)[\\/](?:python[\d.]*(?:\.exe)?["']?\s+-m\s+pip|pip[\d.]*(?:\.exe)?)\b|venv[\\/](?:scripts|bin)[\\/]activate\b.*&&\s*pip"#;
    // 版番号や使い方を表示するだけで、通信も変更もしない
    ABOUT_RE = r"(?im)\b(?:curl|wget|ssh|scp|nc|ncat|socat|npx|uvx|bunx)(?:\.exe)?[ \t]+(?:--version|--help|-V)[ \t]*(?=$|[;&|)])";
    // 環境変数を env に写す書き方と、env を引き継ぐか、1つずつ読み書きするだけの使い方
    ENV_COPY_RE = r"\benv\s*(?::\s*[\w\[\], ]{1,40})?=\s*(?:\{\s*\*\*\s*os\.environ\b|dict\(\s*os\.environ\b|os\.environ\.copy\(\s*\))";
    ENV_USE_RE = r"\benv\s*=\s*env(?=\s*[,)])|\benv\s*=(?!=)|\benv\s*\[(?!\s*:)|\benv\.(?:get|pop|setdefault|update)\(";
    ENV_WORD_RE = r"\benv\b";
    COMMIT_MSG_RE = r#"(\s-m\s*)("[^"]*"|'[^']*')"#;
}

pub const READONLY_VERBS: &[&str] = &[
    "cat", "head", "tail", "less", "grep", "rg", "ls", "dir", "diff", "wc", "cd", "pwd", "type", "get-content", "gc", "select-string", "stat", "file", "sha256sum", "echo", "cut", "sort", "uniq", "tr",
    "basename", "dirname",
];

const GIT: &str = r"\bgit(?:\s+(?:-[Cc]\s+\S+|--[\w-]+(?:=\S+)?))*\s+";
const NETWORK: &str = r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\b";

type Labels = Lazy<Vec<(&'static Label, Rx)>>;

/// GIT と NETWORK の置き場所を埋めて、表を組み立てる。
fn build(rows: &[(&'static Label, &str)]) -> Vec<(&'static Label, Rx)> {
    rows.iter().map(|(label, source)| (*label, Rx::new(&format!("(?im){}", source.replace("<GIT>", GIT).replace("<NETWORK>", NETWORK))))).collect()
}

pub static DENY_PATTERNS: Labels = Lazy::new(|| {
    build(&[
        (&ENV_DUMP, r"(?:^|[;&|(]\s*)(?:printenv|env(?:\s+-0)?|set|export(?:\s+-p)?|declare\s+-[a-z]*[px]|compgen\s+-e|(?:get-childitem|gci|ls|dir|get-item)\s+env:[\\/*]*|cmd(?:\.exe)?\s+/+c\s+set)\s*(?:$|[;&|)])"),
        (&ENV_DUMP, r#"/proc/\S*environ|getenvironmentvariables\(|(?<!env=)(?<!env=dict\()(?<!env=\{\*\*)\bos\.environ\b(?!\s*(?:\.get|\[|\.setdefault))|process\.env\s*\)|\s-p\s+["']?process\.env["']?\s*(?:$|[;&|])|\$env:\*"#),
        (&ENV_DUMP, r#"\bjq\b[^;&|\n]*\s["']?(?:env|\$ENV)["']?\s*(?:$|[;&|)])|\bperl\b[^\n]*%ENV\b(?!%)|\bruby\b[^\n]*(?:\b(?:p|pp|puts|print)[\s(]+ENV\b(?!\s*[\[.])|\bENV\.(?:to_|each|inspect|map))|\bgetenv\(\s*\)|\$_ENV\s*\)|\((?:[^()\n]*[\s,(*])?environ\s*\)|\bconsole\.\w+\([^;\n]*process\.env\b(?!\s*[.\[?])|\bdeno\.env\.toobject\("#),
        (&DEL_FORCED, r"\brm\s+(?:-[a-z]*\s+)*-[a-z]*(?:rf|fr)|\brm\s+(?:.*\s)?-r\b.*\s-f\b|\brm\s+(?:.*\s)?-f\b.*\s-r\b|\brm\s+.*--recursive|remove-item\b.*-recurse|\bdel\s+/[sqf]|\b(?:rd|rmdir)\s+/s|\bfind\b.*\s-delete\b|\bfind\b.*-exec\s+rm\b|shutil\.rmtree|\brmsync\(|\brm\(.*recursive"),
        (&GIT_FORCE, r"<GIT>push\b.*(?:\s-f\b|--force|\s\+\S)"),
        (&GIT_DEFAULT, r"<GIT>push\b.*\s(?:\S*:)?(?:refs/heads/)?(?:main|master)(?:\s|$)"),
        (&GIT_RESET, r"<GIT>(?:reset\b.*--hard|clean\b)"),
        (&PKG_GLOBAL, r"\b(?:npm|pnpm)\b(?=.*\b(?:i|install|add|link)\b)(?=.*(?:\s-g\b|--global\b|--location[= ]global\b))|\byarn\s+global\b|\bpip[\d.]*(?:\.exe)?\b.*\binstall\b.*--user|\buv\s+pip\b.*--system|\b(?:winget|choco|scoop|pipx|gem|conda|mamba)\s+install\b|\buv\s+tool\s+install\b|\binstall-(?:module|package|script)\b"),
        (&ENV_PERSIST, r"\bsetx\b|\breg(?:\.exe)?\s+(?:add|delete|import)\b|setenvironmentvariable\("),
        (&LINK, r"\bmklink\b|\bcreatejunction\b|\bos\.symlink\b|\.symlink_to\b|\bln\s+-[a-z]*s\b|\bnew-item\b[^;|&]*-itemtype\s+(?:junction|symboliclink|hardlink)"),
        (&SYSTEM, r"\b(?:format\s+[a-z]:|diskpart|mkfs|dd\s+if=|format-volume|clear-disk|taskkill|stop-process|wscript)\b"),
    ])
});

pub static ASK_PATTERNS: Labels = Lazy::new(|| {
    build(&[
        (&NET_RUN, r"<NETWORK>[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php|pwsh|powershell|cmd|iex)\b|\b(?:ba|z|da|k)?sh\s+(?:-c\s+)?<?\(?\$?\(\s*(?:curl|wget)\b"),
        (&NET_SEND, r#"<NETWORK>[^\n;&|]*\s(?:-d|--data[\w-]*|-F|--form[\w-]*|-T|--upload-file|--post-(?:data|file)|-body|-infile|(?:-X|--request|-method)[\s=]*(?:post|put|patch|delete))(?=[\s=@]|$)|\b(?:scp|sftp|ftp|nc|ncat|socat|ssh)\b|\b(?:requests|httpx|axios)\.(?:post|put|patch|delete|request)\(|\burlopen\([^()\n]{0,500},|\bmethod\s*[:=]\s*["']?(?:post|put|patch|delete)\b"#),
        (&GIT_REMOTE, r"<GIT>(?:push|remote\s+(?:add|set-url|rename|remove|rm))\b"),
        (&CREDENTIAL, r"\bgh\s+auth\s+(?:token\b|status\b[^\n;&|]*\s(?:-t\b|--show-token\b))"),
        (&NET_ANY, r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|ssh|scp|sftp|ftp|bitsadmin|nc|ncat|socat)\b|<GIT>(?:clone|fetch|pull|push|ls-remote|submodule|remote\s+(?:add|set-url|update))\b|start-bitstransfer|\bcertutil\b.*-urlcache|\burlopen\(|\brequests\.(?:get|post|put|delete|head)\(|\bfetch\(|\bhttps?\.(?:get|request)\(|net\.webclient"),
        (&PKG_ADD, r"\b(?:npm|pnpm)\s+(?:i|install|add|update)\b|\byarn\s+(?:add|install)\b|\bcargo\s+(?:add|install)\b|\bgo\s+(?:get|install)\b|\buv\s+(?:add|pip|sync)\b|\bnpx\b|\buvx\b|\b(?:pnpm|yarn|bun)\s+dlx\b|\bbunx\b"),
        (&GIT_DISCARD, r"<GIT>(?:checkout\s+(?:\S+\s+)?--\s|checkout\s+\.|restore\b(?!.*--staged)|branch\b.*\s(?:-[dD]\b|--delete)|rebase\b|commit\b.*--amend|reset\b|stash\s+(?:drop|clear)|checkout\s+(?:-f|--force)\b|switch\b.*(?:\s-f\b|--force|--discard-changes)|filter-branch|reflog\s+expire)"),
        (&DEL_FILES, r"(?:^|[;&|(]\s*)(?:rm|unlink|ri|del|erase|rd|rmdir|remove-item|truncate|shred)\b|\bgit\s+rm\b"),
    ])
});

/// 環境変数の写しを、起動するプログラムへ引き継ぐだけなら、写す部分を除いて返す。
/// 表示や別名への代入など、ほかの使い方が1つでもあれば、そのまま返す。
pub fn without_passed_env(view: &str) -> String {
    let rest = ENV_COPY_RE.replace(view, |_| "env = 0".into());
    let other_use = ENV_WORD_RE.is_match(&ENV_USE_RE.replace(&rest, |_| String::new()));
    if other_use { view.to_string() } else { rest }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_the_environment_on_is_not_printing_it() {
        for good in ["env = {**os.environ, 'A': '1'}\nrun(['a'], env=env)", "env = dict(os.environ, A='1')\nenv['B'] = '2'\nrun(env=env, check=True)", "env: dict[str, str] = os.environ.copy()\nenv.pop('A')\nrun(env=env)"] {
            assert!(!denied(&without_passed_env(good)), "{good}");
        }
        for bad in ["print(env)", "x = env", "print(f'{env}')", "for k in env: print(k)", "print(env.items())", "run(env=env)\nprint(os.environ)"] {
            assert!(denied(&without_passed_env(&format!("env = {{**os.environ}}\n{bad}"))), "{bad}");
        }
    }

    fn denied(text: &str) -> bool {
        DENY_PATTERNS.iter().any(|(_, p)| p.is_match(text))
    }

    #[test]
    fn asking_about_a_tool_is_not_using_it() {
        for harmless in ["curl --version", "npx --help; ls", "echo $(curl -V)"] {
            assert!(!ABOUT_RE.replace(harmless, |_| "true".into()).contains("curl") && ABOUT_RE.is_match(harmless), "{harmless}");
        }
        for real in ["curl --version http://a", "curl http://a --version", "curl -v http://a", "npx --help-me"] {
            assert!(!ABOUT_RE.is_match(real), "{real}");
        }
    }

    #[test]
    fn deny_table() {
        for bad in ["env", "echo a; printenv", "git -C x push --force", "git push origin main", "npm i -g x", "dump(os.environ)"] {
            assert!(denied(bad), "{bad}");
        }
        for good in ["env FOO=1 x", "git push origin feature", "npm i x", "run(env={**os.environ})", "os.environ.get('A')"] {
            assert!(!denied(good), "{good}");
        }
    }
}
