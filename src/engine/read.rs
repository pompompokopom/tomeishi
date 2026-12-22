// src/engine/read.rs
//! 読み取りだけと言い切れる書き方の一覧。知らないオプションがあれば、変更し得るものとして扱う。

use super::rx::{group, Rx, Table};
use crate::rx;
use once_cell::sync::Lazy;

rx! {
    SORT_RE = r"-[bcCdfghiMnRrsuVz]+|-[kt].*|--(?:numeric-sort|reverse|unique|ignore-case|human-numeric-sort|version-sort|stable|key|field-separator|parallel)(?:=.*)?";
    UNIQ_RE = r"-[cdDuiz]+|-[fsw]\d*|--(?:count|repeated|unique|ignore-case)";
    XXD_RE = r"-(?:[beEipu]+|ps|plain|[clsgo]\d*|cols|len)";
    LESS_RE = r"-[^oO-]+|--(?!log)[\w-]+(?:=.*)?|\+.*";
    TREE_RE = r"-[adfilpstuDrLIPN]+|--[\w-]+(?<!output)(?:=.*)?";
    AWK_RE = r"-[Fv].*|--(?:field-separator|assign)(?:=.*)?";
    SED_OPTION_RE = r"(?s)-[nrEsuz]+e?.*|-e.*|--(?:quiet|silent|regexp-extended|separate|expression(?:=.*)?|null-data)";
    SED_ATTACHED_RE = r"(?s)(?:--expression=|-[nrEsuz]*e)(.*)";
    PS_METHOD_RE = r"(?i)^(?:delete|move|copy|write|create|replace|set|append|open|encrypt|decrypt|kill|stop|remove|clear)";
}

static SED_READ_RE: Table = Lazy::new(|| {
    let address = r"(?:\d+(?:~\d+)?|\$|/(?:[^/\\\n]|\\.)*/I?)";
    Rx::new(&format!(
        r"\s*(?:{address}(?:,(?:\+\d+|~\d+|{address}))?!?)?(?:[pdDPNnGgHhxl=]|[qQ]\d*|y/[^/\n]*/[^/\n]*/|s([^\w\s\\])(?:(?!\1)[^\\\n]|\\.)*\1(?:(?!\1)[^\\\n]|\\.)*\1[gpiI\d]*)?\s*(?:;|$)"
    ))
});
const MAX_SED: usize = 2000;

/// (オプションの一覧, 値を別の語で取るもの, オプション以外に書ける語の数)。
fn read_options(verb: &str) -> Option<(&'static Rx, &'static [&'static str], Option<usize>)> {
    Some(match verb {
        "sort" => (&SORT_RE, &["-k", "-t", "--key", "--field-separator", "--parallel"], None),
        "uniq" => (&UNIQ_RE, &["-f", "-s", "-w"], Some(1)),
        "xxd" => (&XXD_RE, &["-c", "-l", "-s", "-g", "-o", "-cols", "-len"], Some(1)),
        "less" => (&LESS_RE, &[], None),
        "tree" => (&TREE_RE, &["-L", "-I", "-P"], None),
        "awk" | "gawk" | "mawk" | "nawk" => (&AWK_RE, &["-F", "-v"], None),
        _ => return None,
    })
}

/// オプションがすべて一覧にあり、出力先になり得る余分な語がないか。
pub fn options_are_read(verb: &str, texts: &[String]) -> bool {
    let Some((pattern, valued, limit)) = read_options(verb) else { return true };
    let (mut plain, mut index) = (0, 0);
    while let Some(text) = texts.get(index).map(String::as_str) {
        if text.starts_with('-') && !matches!(text, "-" | "--") || verb == "less" && text.starts_with('+') {
            if !pattern.is_full(text) {
                return false;
            }
            index += usize::from(valued.contains(&text));
        } else {
            plain += usize::from(text != "--");
        }
        index += 1;
    }
    limit.is_none_or(|l| plain <= l)
}

/// 表示・置換だけの sed か。書き込み（w）と実行（e）は、一覧にない命令なので false になる。
pub fn sed_is_read(texts: &[String]) -> bool {
    let (mut scripts, mut plain): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    let mut index = 0;
    while let Some(text) = texts.get(index).map(String::as_str) {
        let caps = SED_ATTACHED_RE.full(text);
        let attached = caps.as_ref().map(|c| group(text, c, 1).unwrap_or(""));
        if text.starts_with('-') && text != "-" && !SED_OPTION_RE.is_full(text) {
            return false;
        }
        if text == "--expression" || attached == Some("") {
            index += 1;
            scripts.extend(texts.get(index).map(String::as_str));
        } else if let Some(script) = attached {
            scripts.push(script);
        } else if !text.starts_with('-') {
            plain.push(text);
        }
        index += 1;
    }
    if scripts.is_empty() {
        plain.truncate(1); // -e がなければ、先頭の語が sed スクリプト
        scripts = plain;
    }
    scripts.into_iter().all(sed_script_is_read)
}

fn sed_script_is_read(script: &str) -> bool {
    if script.chars().count() > MAX_SED {
        return false;
    }
    script.lines().all(|line| {
        let mut rest = line;
        while !rest.is_empty() {
            match SED_READ_RE.matched(rest).and_then(|c| c[0]) {
                Some((_, end)) if end > 0 => rest = &rest[end..],
                _ => return false,
            }
        }
        true
    })
}

/// python -m json.tool FILE（出力先の指定なし）か。
pub fn is_json_view(texts: &[String]) -> bool {
    let Some(start) = texts.iter().position(|t| t == "-m") else { return false };
    let rest = &texts[start + 1..];
    let plain = rest.iter().skip(1).filter(|t| *t == "-" || !t.starts_with('-')).count();
    let prefix = texts[..start].iter().all(|t| matches!(t.as_str(), "-X" | "utf8" | "-I" | "-B" | "-u" | "-E" | "-s"));
    prefix && rest.first().is_some_and(|t| t == "json.tool") && plain <= 1
}

/// test -v 'a[$(x)]' のように、引用符の中の置換を実行し得る書き方か。
pub fn evaluates_text(verb: &str, texts: &[String]) -> bool {
    matches!(verb, "test" | "[" | "[[" | "((" | "printf" | "read" | "let" | "unset") && texts.iter().any(|t| t.contains('[') && (t.contains("$(") || t.contains('`')))
}

/// ForEach-Object Delete のような、メンバー名での呼び出しか。
pub fn calls_method(texts: &[String]) -> bool {
    texts.iter().any(|t| !t.starts_with('-') && PS_METHOD_RE.starts(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_read(script: &str) -> bool {
        sed_is_read(&["-n".to_string(), script.to_string()])
    }

    #[test]
    fn sed_scripts() {
        for ok in ["1,20p", "/hooks/,/]/p", "s/a/b/g", "s/a/b/;p", "$p", "s|a|b|"] {
            assert!(is_read(ok), "{ok}");
        }
        for bad in ["1w x", "s/a/b/w x", "s/a/b/e", "e ls"] {
            assert!(!is_read(bad), "{bad}");
        }
    }

    #[test]
    fn option_lists() {
        let list = |t: &[&str]| t.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(options_are_read("sort", &list(&["-k", "2,2", "a"])));
        assert!(!options_are_read("sort", &list(&["-o", "a"])));
        assert!(!options_are_read("uniq", &list(&["a", "b"])));
        assert!(!options_are_read("tree", &list(&["--output=x"])));
    }
}
