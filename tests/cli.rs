use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_WixStone"))
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[cfg(windows)]
#[test]
fn system_lan_requires_a_named_adapter_and_rejects_credentials_and_other_operations() {
    for args in [
        vec![],
        vec!["-n", "missing*", "--password-stdin"],
        vec!["-n", "missing*", "-u", "account"],
        vec!["-n", "missing*", "--check"],
        vec!["-n", "missing*", "--list-interfaces"],
        vec!["-n", "missing*", "--config", "unused"],
    ] {
        let out = program().arg("--system-lan").args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = program()
        .args(["--system-lan", "-n", " "])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("named interface"));
}

#[test]
fn check_and_write_preserve_other_sections_and_legacy_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.conf");
    let initial = "\u{feff}# title\r\n[wixstone]\r\n; keep this\r\nPassword= DURZTUFe\r\nNIC=eth0\r\n[Other]\r\nKey=untouched\r\n";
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
    assert_eq!(saved.matches("[WixStone]").count(), 1);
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
        "Timeout=4\n[wIxStOnE]\nTimeout=2",
        "StartMode=3",
        "DhcpMode=-1",
        "Mask=255.0.255.0",
        "IP=192.0.2.256",
        "DNS6=192.0.2.1",
        "DNS=ff02::1",
        "PingHost=bad..name",
        "Verification=v5",
        "StartMode=2\nVerification=v3",
        "Password= secret!",
        "Service=1\nStartMode=2",
        "DhcpScript=echo secret",
    ] {
        let text = format!("[WixStone]\n{value}\n");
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
fn resolve_uses_system_or_literal_without_loading_a_profile_or_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dns.conf");
    fs::write(
        &path,
        "[WixStone]\nPassword= secret!\nDataFile=absent.mpf\n",
    )
    .unwrap();
    let run = |host| {
        program()
            .arg("-C")
            .arg(&path)
            .args(["--resolve", host])
            .output()
            .unwrap()
    };
    assert_eq!(success(run("::1")).trim(), "AAAA\t::1");
    assert_eq!(success(run("127.0.0.1")).trim(), "A\t127.0.0.1");
    let local = success(run("localhost"));
    assert!(
        local
            .lines()
            .any(|s| matches!(s, "A\t127.0.0.1" | "AAAA\t::1"))
    );
    assert!(!run("invalid..example").status.success());
}

#[test]
fn verification_modes_and_dns_override_survive_a_config_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.conf");
    let run = |args: &[&str]| {
        program()
            .args(["--check", "-C"])
            .arg(&path)
            .args(args)
            .output()
            .unwrap()
    };
    for mode in ["v3", "v4"] {
        let out = success(run(&[
            "-w",
            "--verification",
            mode,
            "--dns",
            "192.0.2.53",
            "--dns6",
            "2001:db8::53",
            "-o",
            "dual.example.com",
        ]));
        assert!(out.contains("V3/V4 enabled"));
        assert_eq!(success(run(&[])), out);
        let config = fs::read_to_string(&path).unwrap();
        assert!(config.contains("DNS6=2001:db8::53\n"));
        assert!(config.contains("DNS=192.0.2.53\n"));
    }
    assert!(
        !run(&["-Av2", "-f", dir.path().to_str().unwrap()])
            .status
            .success()
    );
    assert!(success(run(&["-a2", "-Aauto", "-f", "absent.mpf"])).contains("CERNET"));
}

#[cfg(feature = "gui")]
#[test]
fn desktop_rejects_headless_operations_and_credential_persistence() {
    for option in ["--cli", "-w", "--check", "--list-interfaces", "-k"] {
        let result = program().args(["--gui", option]).output().unwrap();
        assert_eq!(result.status.code(), Some(2));
    }
}

#[cfg(all(target_os = "linux", feature = "gui"))]
#[test]
fn explicit_gui_requires_a_display_before_loading_credentials() {
    let result = program()
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .args(["--gui", "--password-file", "absent"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--cli"));
}

#[test]
fn shipped_configuration_is_accepted_offline() {
    let dir = tempfile::tempdir().unwrap();
    let run = |mode: &str| {
        success(
            program()
                .args(["--cli", "--check", "-C", "src/WixStone.conf", mode, "-f"])
                .arg(dir.path())
                .output()
                .unwrap(),
        )
    };
    assert!(run("-Aauto").contains("V3/V4 enabled"));
    assert!(run("-Alegacy").contains("static template"));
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
