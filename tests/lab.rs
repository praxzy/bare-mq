use std::process::{Command, Output};

fn lab(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lab"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn simulation_cli_records_replays_and_detects_trace_changes() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("bare-mq-test-{}-{unique}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("run.trace");
    let path_text = path.to_str().unwrap();
    let arguments = [
        "simulate",
        "--seed",
        "1",
        "--steps",
        "1000",
        "--connections",
        "1",
        "--effects",
        "1",
        "--trace",
        path_text,
    ];
    let output = lab(&arguments);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let original = std::fs::read(&path).unwrap();
    let replay = lab(&["replay", "--trace", path_text]);
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    assert!(
        !lab(&arguments).status.success(),
        "must not overwrite existing evidence"
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let mut tampered = original.clone();
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    std::fs::write(&path, tampered).unwrap();
    assert!(!lab(&["replay", "--trace", path_text]).status.success());
    std::fs::write(&path, &original[..original.len() / 2]).unwrap();
    assert!(!lab(&["replay", "--trace", path_text]).status.success());
    let mut extra = original;
    extra.extend_from_slice(b"extra\n");
    std::fs::write(&path, extra).unwrap();
    assert!(!lab(&["replay", "--trace", path_text]).status.success());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn simulation_cli_rejects_invalid_arguments() {
    for arguments in [
        vec!["simulate", "--steps", "0"],
        vec!["simulate", "--effects", "65536"],
        vec!["simulate", "--seed", "18446744073709551615", "--seeds", "2"],
        vec!["simulate", "--seeds", "0"],
        vec!["simulate", "--seed"],
        vec!["simulate", "--seed", "1", "--seed", "2"],
        vec!["simulate", "--unknown", "1"],
    ] {
        assert!(!lab(&arguments).status.success(), "accepted {arguments:?}");
    }
}
