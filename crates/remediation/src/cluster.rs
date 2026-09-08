/// [自前] 承認済みの修正を実クラスタへ適用する（オプトイン・既定はドライラン）。
///
/// 安全性の担保:
/// - 既定は `kubectl apply --dry-run=client`（サーバ状態は一切変更しない）。
/// - 本適用は `do_apply == true`（CLI の `--apply`）かつ **作業ツリーが commit 済み
///   （`git status --porcelain` が空）** の両方を満たす場合のみ許可する。
///   ＝「人間が最終判断して commit した内容だけを適用する」という本研究の原則を維持する。
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// `git status --porcelain` の出力から、作業ツリーが commit 済み（クリーン）かを判定する純粋関数。
/// 空（トリム後）ならクリーン。未コミットの変更があればエラー文言を返す。
pub fn ensure_committed(status_porcelain: &str) -> Result<()> {
    if status_porcelain.trim().is_empty() {
        Ok(())
    } else {
        bail!(
            "作業ツリーに未コミットの変更があります。先に内容を確認して git commit してください:\n{}",
            status_porcelain.trim()
        )
    }
}

/// `git status --porcelain` を実行して出力を返す。
fn git_status_porcelain(dir: &Path) -> Result<String> {
    let out = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(dir)
        .output()
        .context("Failed to execute git — is it installed?")?;
    if !out.status.success() {
        bail!(
            "git status failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// kubectl apply の引数を組み立てる純粋関数（テスト可能）。
/// targets が空ならディレクトリを再帰適用、そうでなければ各ファイルを指定する。
fn build_kubectl_args(dir: &Path, targets: &[PathBuf], do_apply: bool) -> Vec<String> {
    let mut args = vec!["apply".to_string()];
    if targets.is_empty() {
        args.push("-f".into());
        args.push(dir.to_string_lossy().into_owned());
        args.push("-R".into());
    } else {
        for t in targets {
            args.push("-f".into());
            args.push(t.to_string_lossy().into_owned());
        }
    }
    if !do_apply {
        args.push("--dry-run=client".into());
    }
    args
}

/// 修正済みマニフェストを実クラスタへ適用する。
///
/// - `do_apply == false`（既定）: `--dry-run=client` で検証のみ。
/// - `do_apply == true`: 作業ツリーが commit 済みであることを確認してから本適用。
pub fn apply_to_cluster(dir: &Path, targets: &[PathBuf], do_apply: bool) -> Result<String> {
    if do_apply {
        let status = git_status_porcelain(dir)?;
        ensure_committed(&status)?;
    }

    let args = build_kubectl_args(dir, targets, do_apply);
    let out = Command::new("kubectl")
        .args(&args)
        .current_dir(dir)
        .output()
        .context("Failed to execute kubectl — is it installed and configured?")?;

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    if !out.status.success() {
        bail!("kubectl apply failed:\n{}", stderr.trim());
    }

    if do_apply {
        println!("✅ 実クラスタへ適用しました。");
    } else {
        println!("[dry-run] サーバ検証のみ実行しました（クラスタは未変更）。本適用するには --apply を付けてください。");
    }
    if !stderr.trim().is_empty() {
        eprintln!("{}", stderr.trim());
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_committed_ok_when_clean() {
        assert!(ensure_committed("").is_ok());
        assert!(ensure_committed("   \n  ").is_ok());
    }

    #[test]
    fn ensure_committed_errors_when_dirty() {
        let err = ensure_committed(" M k8s/role.yaml\n?? generated/x-netpol.yaml").unwrap_err();
        assert!(err.to_string().contains("git commit"));
    }

    #[test]
    fn dry_run_args_add_client_dry_run() {
        let args = build_kubectl_args(Path::new("/repo"), &[], false);
        assert!(args.contains(&"--dry-run=client".to_string()));
        assert!(args.contains(&"-R".to_string()));
    }

    #[test]
    fn apply_args_have_no_dry_run_and_use_targets() {
        let targets = vec![PathBuf::from("a.yaml"), PathBuf::from("b.yaml")];
        let args = build_kubectl_args(Path::new("/repo"), &targets, true);
        assert!(!args.iter().any(|a| a.starts_with("--dry-run")));
        assert_eq!(args.iter().filter(|a| *a == "-f").count(), 2);
    }
}
