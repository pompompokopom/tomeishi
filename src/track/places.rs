// src/track/places.rs
//! git を起動せずに求める、リポジトリと管理フォルダの場所。

use super::git::normal;
use std::fs;
use std::path::{Path, PathBuf};

/// リポジトリの場所。worktree では、作業フォルダと、元のリポジトリの管理フォルダが分かれる。
pub struct Places {
    pub top: PathBuf,
    pub common: PathBuf,
}

/// worktree と submodule の .git ファイルもたどる。
pub fn git_places(cwd: &str) -> Option<Places> {
    for folder in Path::new(cwd).ancestors() {
        let dot_git = folder.join(".git");
        if dot_git.is_dir() {
            return Some(Places { top: folder.to_path_buf(), common: dot_git });
        }
        let text = fs::read_to_string(&dot_git).unwrap_or_default();
        if let Some(target) = text.trim().strip_prefix("gitdir:") {
            let own = folder.join(target.trim()); // 絶対パスなら、そのまま使われる
            let shared = fs::read_to_string(own.join("commondir")).ok().map(|t| own.join(t.trim())).unwrap_or(own);
            return Some(Places { top: folder.to_path_buf(), common: PathBuf::from(normal(&shared.to_string_lossy())) });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn follows_gitdir_files() {
        let base = env::temp_dir().join(format!("gate-worktree-{}", std::process::id()));
        fs::create_dir_all(base.join("wt")).expect("作業フォルダ");
        let real = base.join("real_git");
        fs::write(base.join("wt/.git"), format!("gitdir: {}\n", real.display())).expect(".git");
        let places = git_places(&base.join("wt").to_string_lossy()).expect("場所");
        assert_eq!((places.top, places.common), (base.join("wt"), real));
        // worktree では、元のリポジトリの管理フォルダを使う
        fs::create_dir_all(base.join("main/.git/worktrees/wt")).expect("作業フォルダ");
        fs::write(base.join("main/.git/worktrees/wt/commondir"), "../..\n").expect("commondir");
        fs::write(base.join("wt/.git"), format!("gitdir: {}\n", base.join("main/.git/worktrees/wt").display())).expect(".git");
        assert_eq!(git_places(&base.join("wt").to_string_lossy()).map(|p| p.common), Some(PathBuf::from(normal(&base.join("main/.git").to_string_lossy()))));
        let _ = fs::remove_dir_all(base);
    }
}
