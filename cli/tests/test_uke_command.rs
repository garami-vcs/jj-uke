// Copyright 2026 The Jujutsu Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::fs;

use crate::common::TestEnvironment;

#[test]
fn test_native_init_supports_ordinary_offline_commands_without_git() {
    let test_env = TestEnvironment::default();
    let output = test_env.run_jj_in(".", ["uke", "init", "repo"]);
    insta::assert_snapshot!(output, @r#"
    ------- stderr -------
    Initialized native repo in "repo"
    [EOF]
    "#);

    let work_dir = test_env.work_dir("repo");
    let store_path = work_dir.root().join(".jj/repo/store");
    assert_eq!(
        fs::read_to_string(store_path.join("type")).unwrap(),
        "ukemi"
    );
    assert!(!work_dir.root().join(".git").exists());
    assert!(!store_path.join("git").exists());

    work_dir.write_file("file", "offline content\n");
    work_dir.run_jj(["status"]).success();
    work_dir
        .run_jj(["new", "--message", "Snapshot native content"])
        .success();
    let output = work_dir.run_jj(["file", "show", "--revision", "@-", "file"]);
    insta::assert_snapshot!(output, @"
    offline content
    [EOF]
    ");
    let output = work_dir.run_jj([
        "file",
        "list",
        "--revision",
        "description(exact:\"Snapshot native content\n\")",
    ]);
    insta::assert_snapshot!(output, @"
    file
    [EOF]
    ");
    work_dir.run_jj(["diff", "--from", "root()"]).success();
    work_dir.run_jj(["log"]).success();
    work_dir.run_jj(["undo"]).success();
    work_dir.run_jj(["workspace", "list"]).success();
}

#[test]
fn test_native_remote_configuration_and_dry_run_push() {
    let test_env = TestEnvironment::default();
    test_env.run_jj_in(".", ["uke", "init", "repo"]).success();
    let work_dir = test_env.work_dir("repo");

    work_dir
        .run_jj([
            "uke",
            "remote",
            "add",
            "origin",
            "https://knot.example",
            "did:plc:repo",
        ])
        .success();
    let output = work_dir.run_jj(["uke", "remote", "list"]);
    insta::assert_snapshot!(output, @"
    origin https://knot.example did:plc:repo
    [EOF]
    ");

    work_dir
        .run_jj(["uke", "remote", "set-account", "origin", "did:plc:alice"])
        .success();
    let output = work_dir.run_jj(["uke", "remote", "list"]);
    insta::assert_snapshot!(output, @"
    origin https://knot.example did:plc:repo (account: did:plc:alice)
    [EOF]
    ");

    work_dir.write_file("file", "native content\n");
    work_dir
        .run_jj(["bookmark", "create", "main", "--revision", "@"])
        .success();
    work_dir
        .run_jj(["tag", "set", "v1", "--revision", "@"])
        .success();

    let output = work_dir.run_jj(["uke", "push", "--revision", "@-", "--dry-run"]);
    insta::assert_snapshot!(output, @"
    ------- stderr -------
    Would push 2 native reference update(s) to origin.
    [EOF]
    ");
    let output = work_dir.run_jj(["uke", "push", "--change", "@", "--dry-run"]);
    insta::assert_snapshot!(output, @"
    ------- stderr -------
    Would push 1 native reference update(s) to origin.
    [EOF]
    ");
    let output = work_dir.run_jj(["uke", "push", "--named", "release=@", "--dry-run"]);
    insta::assert_snapshot!(output, @"
    ------- stderr -------
    Would push 1 native reference update(s) to origin.
    [EOF]
    ");
    assert!(
        work_dir
            .run_jj(["bookmark", "list", "release"])
            .stdout
            .is_empty()
    );

    let output = work_dir.run_jj([
        "uke",
        "push",
        "--bookmark",
        "main",
        "--tag",
        "v1",
        "--revision",
        "@",
        "--change",
        "@",
        "--named",
        "release=@",
        "--all",
        "--tracked",
        "--deleted",
        "--dry-run",
    ]);
    insta::assert_snapshot!(output, @"
    ------- stderr -------
    Would push 4 native reference update(s) to origin.
    [EOF]
    ");
}

#[test]
fn test_native_push_rejects_malformed_named_selector_before_transport() {
    let test_env = TestEnvironment::default();
    test_env.run_jj_in(".", ["uke", "init", "repo"]).success();
    let work_dir = test_env.work_dir("repo");
    let output = work_dir.run_jj(["uke", "push", "--named", "release", "--dry-run"]);

    insta::assert_snapshot!(output, @r#"
    ------- stderr -------
    Error: Named native push target "release" must use NAME=REVISION
    [EOF]
    [exit status: 1]
    "#);
}

#[test]
fn test_native_transport_validates_extra_ca_before_network() {
    let test_env = TestEnvironment::default();
    let output = test_env.run_jj_with(|command| {
        command
            .args(["uke", "clone", "https://knot.example/did:plc:repo", "clone"])
            .env("JJ_UKE_EXTRA_CA", "relative-ca.pem")
    });
    insta::assert_snapshot!(output, @"
    ------- stderr -------
    Error: JJ_UKE_EXTRA_CA must be an absolute path
    [EOF]
    [exit status: 1]
    ");

    test_env.run_jj_in(".", ["uke", "init", "repo"]).success();
    let work_dir = test_env.work_dir("repo");
    work_dir
        .run_jj([
            "uke",
            "remote",
            "add",
            "origin",
            "https://knot.example",
            "did:plc:repo",
        ])
        .success();
    let missing_ca = test_env.work_dir("missing-ca.pem").root().to_owned();
    let output = work_dir.run_jj_with(|command| {
        command
            .args(["uke", "fetch"])
            .env("JJ_UKE_EXTRA_CA", &missing_ca)
    });
    insta::assert_snapshot!(output, @r#"
    ------- stderr -------
    Error: Failed to read additional Ashi CA certificate $TEST_ENV/missing-ca.pem
    Caused by: No such file or directory (os error 2)
    [EOF]
    [exit status: 1]
    "#);

    let malformed_ca = test_env.work_dir("malformed-ca.pem").root().to_owned();
    fs::write(&malformed_ca, "not a PEM certificate\n").unwrap();
    work_dir
        .run_jj(["bookmark", "create", "main", "--revision", "@"])
        .success();
    let output = work_dir.run_jj_with(|command| {
        command
            .args(["uke", "push", "--bookmark", "main"])
            .env("JJ_UKE_EXTRA_CA", &malformed_ca)
    });
    insta::assert_snapshot!(output, @r#"
    ------- stderr -------
    Error: Invalid additional Ashi CA certificate
    Caused by: invalid additional Ashi CA: PEM does not contain an X.509 certificate
    [EOF]
    [exit status: 1]
    "#);

    let oversized_ca = test_env.work_dir("oversized-ca.pem").root().to_owned();
    fs::write(&oversized_ca, vec![b'x'; 1024 * 1024 + 1]).unwrap();
    let output = work_dir.run_jj_with(|command| {
        command
            .args(["uke", "fetch"])
            .env("JJ_UKE_EXTRA_CA", &oversized_ca)
    });
    insta::assert_snapshot!(output, @r#"
    ------- stderr -------
    Error: Additional Ashi CA certificate $TEST_ENV/oversized-ca.pem exceeds the 1 MiB limit
    [EOF]
    [exit status: 1]
    "#);
}

#[test]
fn test_explicit_credential_command_overrides_native_authentication() {
    let test_env = TestEnvironment::default();
    let helper = assert_cmd::cargo::cargo_bin!("fake-echo");
    let helper_command = format!(
        "'{}' '{{\"accounts\":[\"did:plc:alice\"],\"token\":\"short-lived\"}}'",
        helper.display()
    );
    let output = test_env.run_jj_with(|command| {
        command
            .args(["uke", "auth", "status", "did:plc:alice"])
            .env("JJ_UKE_CREDENTIAL_COMMAND", helper_command)
    });

    insta::assert_snapshot!(output, @"
    did:plc:alice authenticated
    [EOF]
    ");
}
