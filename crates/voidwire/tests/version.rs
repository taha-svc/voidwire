use assert_cmd::Command;
use predicates::str::contains;

#[test]
fn both_binaries_print_the_version() {
    for bin in ["voidwire", "vw"] {
        Command::cargo_bin(bin)
            .unwrap()
            .arg("--version")
            .assert()
            .success()
            .stdout(contains(env!("CARGO_PKG_VERSION")));
    }
}
