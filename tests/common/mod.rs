use std::path::{Path, PathBuf};

pub fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        // A concurrent fork can inherit the test process's writable descriptor
        // until exec, causing ETXTBSY on Linux. Only the copy child opens the
        // executable for writing, and it exits before we return the path.
        let mut source = tempfile::NamedTempFile::new().expect("stage fixture");
        source.write_all(body.as_bytes()).expect("write fixture");
        let status = Command::new("/bin/cp")
            .arg(source.path())
            .arg(&path)
            .status()
            .expect("copy fixture");
        assert!(status.success(), "copy fixture failed: {status}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    #[cfg(not(unix))]
    std::fs::write(&path, body).expect("write fixture");
    path
}
