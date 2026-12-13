use super::*;
use std::os::unix::process::CommandExt;

pub(in crate::control) fn expected() -> Option<&'static str> {
    option_env!("SPLIT_RESIDENT_SHA256")
}

fn selected(cmd: &str, role: Option<&str>) -> bool {
    cmd == "service" || (cmd == "worker" && matches!(role, Some("dns" | "observe")))
}

pub(in crate::control) fn dispatch(cmd: &str, args: &[String]) -> Result<()> {
    let Some(sum) = expected() else { return Ok(()) };
    let role = args.first().map(String::as_str);
    if !selected(cmd, role) {
        return Ok(());
    }
    let current = std::env::current_exe()?.canonicalize()?;
    if current != Path::new(BIN) && !(cmd == "worker" && role == Some("dns")) {
        return Ok(());
    }
    let companion = current.with_file_name("network-domain-resident");
    let path = companion.to_str().context("resident path")?;
    service::trusted(current.to_str().context("engine path")?, 0o755)?;
    verify_image(path, sum)?;
    Err(std::process::Command::new(path)
        .arg(cmd)
        .args(args)
        .exec()
        .into())
}

pub(in crate::control) fn installed(sum: &str) -> Result<()> {
    verify_image(RESIDENT, sum)
}

fn verify_image(path: &str, sum: &str) -> Result<()> {
    service::trusted(path, 0o755)?;
    ensure!(digest(path)? == sum, "resident executable changed");
    Ok(())
}

pub(in crate::control) fn check_pair() -> Result<()> {
    let bin = std::env::current_exe()?.canonicalize()?;
    let sum = expected().context("engine was built without a resident executable")?;
    let data = image(bin.to_str().context("invalid program path")?, sum)?;
    println!("resident_bytes={} sha256={sum}", data.len());
    Ok(())
}

pub(super) fn image(bin: &str, sum: &str) -> Result<Vec<u8>> {
    let path = Path::new(bin).with_file_name("network-domain-resident");
    let bytes = load(&path, 32 << 20, None)?;
    ensure!(
        !bytes.is_empty() && sha(&bytes) == sum,
        "resident executable does not match engine"
    );
    Ok(bytes)
}

pub(super) fn stage_dns(mac: &Mac, bin: &str, sum: &str, dir: &Path) -> Result<PathBuf> {
    let bytes = image(bin, sum)?;
    let path = dir.join("network-domain-resident");
    atomic(&path, &bytes, 0o755, true)?;
    let path = path.to_str().context("resident preflight path")?;
    verify_image(path, sum)?;
    mac.run(&["/usr/bin/codesign", "--verify", "--strict", path])?;
    ensure!(
        mac.run(&[path, "version"])?.trim()
            == format!("network-domain-resident {}", crate::VERSION),
        "resident version mismatch"
    );
    let staged = dir.join("network-domain-engine");
    let engine = load(bin, 128 << 20, None)?;
    atomic(&staged, &engine, 0o755, true)?;
    let full = staged.to_str().context("preflight engine path")?;
    service::trusted(full, 0o755)?;
    mac.run(&["/usr/bin/codesign", "--verify", "--strict", full])?;
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_long_lived_non_proxy_roles_use_the_companion() {
        assert!(selected("service", Some("-c")));
        for name in ["dns", "observe"] {
            assert!(selected("worker", Some(name)));
        }
        for name in [
            "health",
            "guard",
            "routes",
            "status",
            "verify-page",
            "unknown",
        ] {
            assert!(!selected("worker", Some(name)));
        }
        for name in [
            "upgrade",
            "run",
            "wired-app",
            "maintenance",
            "check-service",
        ] {
            assert!(!selected(name, None));
        }
    }
    #[test]
    fn changed_and_linked_images_fail_before_install() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("network-domain-resident");
        let bin = d.path().join("network-domain-engine");
        let bin = bin.to_str().unwrap();
        let sum = sha(b"v1");
        assert!(image(bin, &sum).is_err());
        fs::write(&path, b"v1")?;
        assert_eq!(image(bin, &sum)?, b"v1");
        fs::write(&path, b"v2")?;
        assert!(image(bin, &sum).is_err());
        fs::rename(&path, d.path().join("other"))?;
        std::os::unix::fs::symlink("other", &path)?;
        assert!(image(bin, &sha(b"v2")).is_err());
        Ok(())
    }
}
