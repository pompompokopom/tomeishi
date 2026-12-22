// src/engine/labels.rs
//! コマンドと通信の規則。判定は番号と属性だけを使い、文言は表示のためだけに持つ。

use crate::common::{Decision, GateResult};
use crate::lang::pick;

#[derive(Debug, PartialEq, Eq)]
pub struct Label {
    pub id: &'static str,
    /// [Auto] のターンで、確認を省いてよいか。
    pub auto: bool,
    title: [&'static str; 2],
    fix: [&'static str; 2],
}

const fn label(id: &'static str, title: [&'static str; 2], fix: [&'static str; 2]) -> Label {
    Label { id, auto: false, title, fix }
}

const fn auto(id: &'static str, title: [&'static str; 2], fix: [&'static str; 2]) -> Label {
    Label { id, auto: true, title, fix }
}

pub static ENV_DUMP: Label = label("ENV-01", ["環境変数の一括出力", "Printing all environment variables"], ["必要な変数を1つだけ名前で指定する", "Name the single variable you need"]);
pub static ENV_PERSIST: Label = label("ENV-02", ["永続的な環境変数・レジストリ変更", "Persistent environment or registry change"], ["そのコマンドの中だけで変数を設定する", "Set the variable for that command only"]);
pub static DEL_FORCED: Label = label("DEL-01", ["危険な強制再帰削除", "Forced recursive deletion"], ["対象をユーザーに示し、削除を依頼する", "Show the target to the user and ask them to delete it"]);
pub static DEL_FILES: Label = label("DEL-02", ["ファイル・フォルダ削除", "Deleting files or folders"], ["対象の一覧と復元方法を示して承認を得る", "List the targets and how to restore them, then get approval"]);
pub static GIT_FORCE: Label = label("GIT-01", ["Gitの強制push", "Force push"], ["通常の push をユーザーに依頼する", "Ask the user to run a normal push"]);
pub static GIT_DEFAULT: Label = label("GIT-02", ["既定ブランチへの直接push", "Direct push to the default branch"], ["作業ブランチを作り、push はユーザーに依頼する", "Create a work branch and ask the user to push"]);
pub static GIT_RESET: Label = label("GIT-03", ["git reset --hard / clean による破棄", "Discarding work with git reset --hard / clean"], ["git stash か、別ブランチでの作り直しを提案する", "Suggest git stash or redoing the work on another branch"]);
pub static GIT_REMOTE: Label = label("GIT-04", ["Git のリモート変更・push", "Git push or remote change"], ["送り先と内容を示し、ユーザーに依頼する", "Show the destination and content, and ask the user"]);
pub static GIT_DISCARD: Label = label("GIT-05", ["Gitの変更破棄・履歴変更", "Discarding changes or rewriting Git history"], ["消える内容を示して承認を得る", "Show what will be lost and get approval"]);
pub static PKG_GLOBAL: Label = label("PKG-01", ["グローバル環境へのパッケージ導入", "Installing packages globally"], ["プロジェクト内の .venv や node_modules に入れる", "Install into the project's .venv or node_modules"]);
pub static PKG_NO_VENV: Label = label("PKG-02", ["venvを経由しない pip install", "pip install outside a venv"], [".venv の中の python -m pip install を使う", "Use python -m pip install from inside .venv"]);
pub static PKG_ADD: Label = auto("PKG-03", ["パッケージの追加・更新", "Adding or updating packages"], ["名前・理由・公式リポジトリを示して承認を得る", "Show the name, reason and official repository, then get approval"]);
pub static PKG_VENV: Label = auto("PKG-04", ["venvへのパッケージ追加", "Adding packages to the venv"], ["名前・理由・公式リポジトリを示して承認を得る", "Show the name, reason and official repository, then get approval"]);
pub static LINK: Label = label("LINK-01", ["リンク（ジャンクション・シンボリックリンク）の作成", "Creating a symlink or junction"], ["実体のパスを直接使う", "Use the real path directly"]);
pub static SYSTEM: Label = label("SYS-01", ["ディスク初期化・プロセス強制終了", "Formatting disks or killing processes"], ["対象をユーザーに示し、操作を依頼する", "Show the target to the user and ask them to do it"]);
pub static BASH_NUL: Label = label("SHELL-02", ["Bashでの > nul 出力", "Redirecting to > nul in Bash"], ["/dev/null を使う", "Use /dev/null"]);
pub static NET_RUN: Label = label("NET-01", ["取得した内容の実行", "Running downloaded content"], ["いったん保存し、中身を確認してから実行する", "Save it, read it, then run it"]);
pub static NET_SEND: Label = label("NET-02", ["データの送信", "Sending data out"], ["送り先と内容を示して承認を得る", "Show the destination and content, then get approval"]);
pub static NET_ANY: Label = auto("NET-03", ["外部通信", "Network access"], ["取得元と理由を示して承認を得る", "Show the source and reason, then get approval"]);
pub static NET_URL: Label = auto("NET-04", ["外部URL取得", "Fetching an external URL"], ["取得元と理由を示して承認を得る", "Show the source and reason, then get approval"]);
pub static NET_LOCAL: Label = auto("NET-05", ["ローカル/プライベートIPへのアクセス", "Access to a local or private IP"], ["接続先と理由を示して承認を得る", "Show the destination and reason, then get approval"]);
pub static CREDENTIAL: Label = label("CRED-01", ["認証トークンの表示", "Showing an auth token"], ["値は表示せず、必要な理由をユーザーに示して承認を得る", "Do not print the value; tell the user why it is needed and get approval"]);

impl Label {
    fn text(&self, detail: &str) -> String {
        let more = if detail.is_empty() { String::new() } else { format!(": {detail}") };
        format!("{} {}{more} → {}", self.id, pick(self.title[0], self.title[1]), pick(self.fix[0], self.fix[1]))
    }

    pub fn deny(&self) -> GateResult {
        GateResult::deny(self.text(""))
    }

    /// detail は、接続先など。空でもよい。
    pub fn ask(&self, detail: &str) -> GateResult {
        GateResult { decision: Decision::Ask, reason: self.text(detail), auto: self.auto }
    }
}
