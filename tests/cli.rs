use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mentorust"))
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn check_and_write_preserve_other_sections_and_legacy_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.conf");
    let initial = "\u{feff}# title\r\n[mentorust]\r\n; keep this\r\nPassword= DURZTUFe\r\nNIC=eth0\r\n[Other]\r\nKey=untouched\r\n";
    fs::write(&path, initial).unwrap();
    let mut check = program();
    check
        .arg("--check")
        .arg("-C")
        .arg(&path)
        .args(["-neth1", "-S", "1", "-uuser"]);
    success(check.output().unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), initial);
    let text = success(check.arg("-w").output().unwrap());
    assert!(!text.contains("secret"));
    let saved = fs::read_to_string(&path).unwrap();
    assert!(saved.contains("; keep this\nPassword= DURZTUFe\nNIC=eth1\n"));
    assert!(saved.contains("Service=1\nUsername=user\n[Other]\nKey=untouched\n"));
    assert_eq!(saved.matches("Service=").count(), 1);
    success(
        program()
            .args(["--check", "--config"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn writing_an_empty_utf8_config_creates_one_reloadable_section() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.conf");
    fs::write(&path, "\u{feff}\r\n").unwrap();
    let mut cmd = program();
    cmd.args(["--check", "-w", "-C"]).arg(&path).arg("-neth0");
    success(cmd.output().unwrap());
    let saved = fs::read_to_string(&path).unwrap();
    assert_eq!(saved.matches("[Mentorust]").count(), 1);
    assert!(saved.contains("Nic=eth0\n"));
    success(cmd.output().unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), saved);
}

#[test]
fn stdin_password_is_preserved_and_does_not_appear_in_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.conf");
    let mut child = program()
        .args(["--check", "-w", "--password-stdin", "-C"])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"secret\r\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret"));
    assert!(!success(output).contains("secret"));
    assert!(
        fs::read_to_string(path)
            .unwrap()
            .contains("Password= DURZTUFe\n")
    );
}

#[test]
fn invalid_input_never_changes_the_config_or_prints_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invalid.conf");
    for value in [
        "Unknown=secret",
        "Timeout=0",
        "Timeout=4\ntimeout=2",
        "Timeout=4\n[mEnToRuSt]\nTimeout=2",
        "StartMode=3",
        "DhcpMode=-1",
        "Mask=255.0.255.0",
        "IP=192.0.2.256",
        "Password= secret!",
        "Service=1\nStartMode=2",
        "DhcpScript=echo secret",
    ] {
        let text = format!("[Mentorust]\n{value}\n");
        fs::write(&path, &text).unwrap();
        let output = program()
            .args(["--check", "-w", "-C"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{value}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret"));
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
}

#[test]
fn su_config_decodes_gbk_and_removes_terminal_controls() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("SuConfig.dat");
    fs::write(
        &file,
        [0, 0xd6, 0xd0, 0xce, 0xc4, 0x1b, b'!', 0].map(|b| !b),
    )
    .unwrap();
    let result = success(program().arg("-q").arg(file).output().unwrap());
    assert_eq!(result.trim(), "中文!");
}

#[test]
fn shipped_configuration_is_accepted_offline() {
    success(
        program()
            .args(["--check", "-C", "src/mentorust.conf"])
            .output()
            .unwrap(),
    );
}

#[test]
fn password_file_round_trips_full_length_without_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.conf");
    let password = dir.path().join("password");
    let secret = "x".repeat(64);
    fs::write(&password, format!("{secret}\n")).unwrap();
    let mut cmd = program();
    cmd.args(["--check", "-w", "-C"])
        .arg(&path)
        .arg("--password-file")
        .arg(&password);
    assert!(!success(cmd.output().unwrap()).contains(&secret));
    let saved = fs::read_to_string(&path).unwrap();
    let encoded = saved
        .lines()
        .find_map(|l| l.strip_prefix("Password= "))
        .unwrap();
    assert_eq!(encoded.len(), 88);
    success(
        program()
            .args(["--check", "-w", "-C"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    for invalid in [format!("{secret}x"), String::from("first\nsecond\n")] {
        fs::write(&password, invalid).unwrap();
        assert!(!cmd.output().unwrap().status.success());
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    }
}
