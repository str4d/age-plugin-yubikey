use std::env;
use std::io::Write;

use base64::Engine;
use bech32::{Bech32, Hrp};
use std::path::Path;
use std::process::{Command, Stdio};

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_age-plugin-yubikey");
const RECIPIENT: &str = "age1yubikey1q2w7u3vpya839jxxuq8g0sedh3d740d4xvn639sqhr95ejj8vu3hyfumptt";

type P384Kem = hpke::kem::MlKem1024P384;
const P384_STANZA: &str = "mlkem1024p384-v1@age-plugin-yubikey.invalid";

fn p384_keypair() -> (<P384Kem as hpke::Kem>::PrivateKey, String) {
    use hpke::{Kem, Serializable};
    let (sk, pk) =
        P384Kem::gen_keypair_with_rng(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng));
    (
        sk,
        age_core::primitives::bech32_encode(
            Hrp::parse_unchecked("age1yubikeypq384"),
            &pk.to_bytes(),
        ),
    )
}

fn unwrap_p384(sk: &<P384Kem as hpke::Kem>::PrivateKey, enc: &str, body: &[u8]) -> Vec<u8> {
    use age_core::secrecy::ExposeSecret;
    use hpke::Deserializable;
    let enc = base64::prelude::BASE64_STANDARD_NO_PAD.decode(enc).unwrap();
    let enc = <P384Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).unwrap();
    age_core::primitives::hpke_open::<P384Kem>(
        &enc,
        sk,
        b"age-plugin-yubikey/mlkem1024p384/v1",
        body,
    )
    .unwrap()
    .expose_secret()
    .to_vec()
}

#[test]
fn p384_plugin_protocol_wraps_multiple_keys_for_multiple_recipients() {
    let pairs = [p384_keypair(), p384_keypair()];
    let mut conn =
        age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "recipient-v1").unwrap();
    conn.unidir_send(|mut phase| {
        for (_, r) in &pairs {
            phase.send("add-recipient", &[r.as_str()], &[])?;
        }
        phase.send("extension-labels", &[], &[])?;
        phase.send("wrap-file-key", &[], &[1; 16])?;
        phase.send("wrap-file-key", &[], &[2; 16])
    })
    .unwrap();
    let mut counts = [0; 2];
    let mut labeled = false;
    conn.bidir_receive(&["labels", "recipient-stanza", "error"], |s, reply| {
        match s.tag.as_str() {
            "labels" => {
                assert_eq!(s.args, ["postquantum"]);
                labeled = true;
            }
            "recipient-stanza" => {
                assert_eq!(s.args[1], P384_STANZA);
                let i: usize = s.args[0].parse().unwrap();
                let key = unwrap_p384(&pairs[counts[i]].0, &s.args[3], &s.body);
                assert_eq!(key, vec![i as u8 + 1; 16]);
                counts[i] += 1;
            }
            tag => panic!("unexpected {tag}"),
        }
        reply.ok(None)
    })
    .unwrap();
    assert!(labeled);
    assert_eq!(counts, [2, 2]);
}

#[test]
fn p384_refuses_missing_labels_and_classical_mixing() {
    for (labels, classical) in [(false, false), (true, true)] {
        let (_, r) = p384_keypair();
        let mut conn =
            age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "recipient-v1").unwrap();
        conn.unidir_send(|mut phase| {
            phase.send("add-recipient", &[r.as_str()], &[])?;
            if classical {
                phase.send("add-recipient", &[RECIPIENT], &[])?;
            }
            if labels {
                phase.send("extension-labels", &[], &[])?;
            }
            phase.send("wrap-file-key", &[], &[1; 16])
        })
        .unwrap();
        let mut errors = 0;
        conn.bidir_receive(&["labels", "error", "recipient-stanza"], |s, reply| {
            assert_ne!(s.tag, "recipient-stanza");
            if s.tag == "error" {
                errors += 1;
            }
            reply.ok(None)
        })
        .unwrap();
        assert!(errors > 0);
    }
}

#[test]
#[test_with::executable(age)]
fn unmodified_age_cli_dispatches_p384_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    let alias = tmp.path().join(if cfg!(windows) {
        "age-plugin-yubikeypq384.exe"
    } else {
        "age-plugin-yubikeypq384"
    });
    std::fs::copy(PLUGIN_BIN, &alias).unwrap();
    let (sk, r) = p384_keypair();
    let path = env::join_paths(
        std::iter::once(tmp.path().to_path_buf())
            .chain(env::split_paths(&env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let mut child = Command::new("age")
        .args(["-r", &r])
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"public conformance test")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut lines = output.stdout.split(|&b| b == b'\n');
    assert_eq!(lines.next().unwrap(), b"age-encryption.org/v1");
    let line = std::str::from_utf8(lines.next().unwrap()).unwrap();
    let fields: Vec<_> = line.split_whitespace().collect();
    assert_eq!(fields[0], "->");
    assert_eq!(fields[1], P384_STANZA);
    let body = base64::prelude::BASE64_STANDARD_NO_PAD
        .decode(lines.next().unwrap())
        .unwrap();
    assert_eq!(unwrap_p384(&sk, fields[3], &body).len(), 16);
}

fn hybrid_recipient() -> String {
    let mut raw = vec![0; 1184];
    raw.extend_from_slice(&[
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ]);
    age_core::primitives::bech32_encode(bech32::Hrp::parse_unchecked("age1tagpq"), &raw)
}

fn identity_stub(bytes: &[u8]) -> String {
    bech32::encode_upper::<Bech32>(Hrp::parse_unchecked("AGE-PLUGIN-YUBIKEY-"), bytes).unwrap()
}

#[test]
fn identity_ignores_old_and_mismatched_long_stubs() {
    let prefix = [42, 0, 0, 0, 0x82, 0xff, 0xff, 0xff, 0xff];
    let old_identity = identity_stub(&prefix);
    let tag_identity = identity_stub(&[&prefix[..5], &[1], &prefix[5..], &[0; 28]].concat());
    let tagpq_identity = identity_stub(&[&prefix[..5], &[2], &[0; 32], &prefix[5..]].concat());
    let b64 = base64::prelude::BASE64_STANDARD_NO_PAD;
    let point = b64.decode("BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo").unwrap();
    let hybrid_enc = b64.encode([&[0u8; 1088][..], &point].concat());

    let mut conn =
        age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "identity-v1").unwrap();
    conn.unidir_send(|mut phase| {
        for identity in [&old_identity, &tag_identity, &tagpq_identity] {
            phase.send("add-identity", &[identity], &[])?;
        }
        phase.send(
            "recipient-stanza",
            &["0", "p256tagv2", "idJmVA", "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo"],
            &base64::prelude::BASE64_STANDARD_NO_PAD.decode("J5WmO5MSY55Y8xcdjcAwNlD1nKb/atUHmJhHLiJlzjE").unwrap(),
        )?;
        phase.send(
            "recipient-stanza",
            &["1", "mlkem768p256tagv2", "AAAAAA", &hybrid_enc],
            &[0; 32],
        )
    }).unwrap();
    conn.bidir_receive(
        &[
            "error",
            "file-key",
            "msg",
            "confirm",
            "request-secret",
            "request-public",
        ],
        |stanza, _reply| panic!("unexpected plugin output: {} {:?}", stanza.tag, stanza.args),
    )
    .unwrap();
}

#[test]
fn cli_help_and_version() {
    let help = Command::new(PLUGIN_BIN).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8([help.stdout, help.stderr].concat()).unwrap();
    for option in [
        "--generate",
        "--list",
        "--list-all",
        "--identity",
        "--age-plugin",
        "--force",
        "--name",
        "--serial",
        "--slot",
        "--pin-policy",
        "--touch-policy",
        "--type",
    ] {
        assert!(help.contains(option), "missing {option} in --help");
    }
    let version = Command::new(PLUGIN_BIN).arg("-V").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        concat!("age-plugin-yubikey ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn cli_rejects_invalid_options_before_device_access() {
    for args in [
        &["--generate", "--list"][..],
        &["--force"],
        &["--list-all", "--slot", "1"],
        &["-l", "--slot", "21"],
        &["-l", "--pin-policy", "invalid"],
        &["-i", "--touch-policy", "invalid"],
        &["-l", "-t", "invalid"],
        &["--age-plugin=bogus"],
        &["-l", "--force"],
        &["-i", "--force"],
        &["--list-all", "--force"],
    ] {
        let output = Command::new(PLUGIN_BIN).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(!output.stderr.is_empty(), "missing diagnostic for {args:?}");
    }
}

#[test]
fn recipient_plugin_wraps_each_file_key() {
    let mut conn =
        age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "recipient-v1").unwrap();
    conn.unidir_send(|mut phase| {
        phase.send("add-recipient", &[RECIPIENT], &[])?;
        phase.send("extension-labels", &[], &[])?;
        phase.send("wrap-file-key", &[], &[1; 16])?;
        phase.send("wrap-file-key", &[], &[2; 16])
    })
    .unwrap();
    let mut indices = vec![];
    let mut labels = None;
    conn.bidir_receive(&["recipient-stanza", "labels", "error"], |stanza, reply| {
        if stanza.tag == "labels" {
            labels = Some(stanza.args);
        } else {
            assert_eq!(stanza.tag, "recipient-stanza");
            assert_eq!(stanza.args[1], "piv-p256");
            assert_eq!(stanza.body.len(), 32);
            indices.push(stanza.args[0].clone());
        }
        reply.ok(None)
    })
    .unwrap();
    indices.sort();
    assert_eq!(indices, ["0", "1"]);
    assert_eq!(labels, Some(vec![]));
}

#[test]
fn labeled_hybrid_recipient_advertises_postquantum() {
    let recipient = hybrid_recipient();
    let mut conn =
        age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "recipient-v1").unwrap();
    conn.unidir_send(|mut phase| {
        phase.send("add-recipient", &[recipient.as_str()], &[])?;
        phase.send("extension-labels", &[], &[])?;
        phase.send("wrap-file-key", &[], &[1; 16])
    })
    .unwrap();
    let mut labels = None;
    let mut stanza = None;
    conn.bidir_receive(
        &["labels", "recipient-stanza", "error"],
        |reply_stanza, reply| {
            match reply_stanza.tag.as_str() {
                "labels" => labels = Some(reply_stanza.args),
                "recipient-stanza" => stanza = Some(reply_stanza),
                tag => panic!("unexpected {tag}"),
            }
            reply.ok(None)
        },
    )
    .unwrap();
    assert_eq!(labels, Some(vec!["postquantum".to_owned()]));
    assert_eq!(stanza.unwrap().args[1], "mlkem768p256tagv2");
}

#[test]
fn mixed_typed_recipients_are_rejected() {
    let recipient = hybrid_recipient();
    let mut conn =
        age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "recipient-v1").unwrap();
    conn.unidir_send(|mut phase| {
        phase.send("add-recipient", &[recipient.as_str()], &[])?;
        phase.send(
            "add-recipient",
            &["age-plugin-yubikey"],
            RECIPIENT.as_bytes(),
        )?;
        phase.send("extension-labels", &[], &[])?;
        phase.send("wrap-file-key", &[], &[1; 16])
    })
    .unwrap();
    let mut got_error = false;
    conn.bidir_receive(&["error", "recipient-stanza"], |stanza, reply| {
        got_error = stanza.tag == "error";
        reply.ok(None)
    })
    .unwrap();
    assert!(got_error);
}

#[test]
fn hybrid_recipient_requires_extension_labels() {
    let recipient = hybrid_recipient();
    let mut conn =
        age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), "recipient-v1").unwrap();
    conn.unidir_send(|mut phase| {
        phase.send("add-recipient", &[recipient.as_str()], &[])?;
        phase.send("wrap-file-key", &[], &[1; 16])
    })
    .unwrap();
    let mut got_error = false;
    conn.bidir_receive(&["error", "recipient-stanza"], |stanza, reply| {
        got_error = stanza.tag == "error";
        reply.ok(None)
    })
    .unwrap();
    assert!(got_error);
}

#[test]
fn plugin_reports_index_of_invalid_input() {
    for (machine, input, kind) in [
        ("recipient-v1", "add-recipient", "recipient"),
        ("identity-v1", "add-identity", "identity"),
    ] {
        let mut conn = age_core::plugin::Connection::open(Path::new(PLUGIN_BIN), machine).unwrap();
        conn.unidir_send(|mut phase| {
            phase.send(input, &["not-bech32"], &[])?;
            if machine == "recipient-v1" {
                phase.send("wrap-file-key", &[], &[1; 16])?;
            }
            Ok(())
        })
        .unwrap();
        let mut errors = vec![];
        conn.bidir_receive(
            &["error", "file-key", "recipient-stanza"],
            |stanza, reply| {
                assert_eq!(stanza.tag, "error");
                errors.push(stanza.args);
                reply.ok(None)
            },
        )
        .unwrap();
        assert_eq!(errors, [[kind, "0"]]);
    }
}

#[test_with::env(YUBIKEY_SERIAL, YUBIKEY_SLOT)]
#[cfg_attr(all(unix, not(target_os = "macos")), test_with::executable(pcscd))]
#[test]
fn recipient_and_identity_match() {
    let recipient = Command::new(PLUGIN_BIN)
        .arg("--list")
        .arg("--serial")
        .arg(env::var("YUBIKEY_SERIAL").unwrap())
        .arg("--slot")
        .arg(env::var("YUBIKEY_SLOT").unwrap())
        .output()
        .unwrap();
    assert_eq!(recipient.status.code(), Some(0));

    let identity = Command::new(PLUGIN_BIN)
        .arg("--identity")
        .arg("--serial")
        .arg(env::var("YUBIKEY_SERIAL").unwrap())
        .arg("--slot")
        .arg(env::var("YUBIKEY_SLOT").unwrap())
        .output()
        .unwrap();
    assert_eq!(identity.status.code(), Some(0));

    let recipient_file = String::from_utf8_lossy(&recipient.stdout);
    let recipient = recipient_file.lines().last().unwrap();
    let identity = String::from_utf8_lossy(&identity.stdout);
    assert!(identity.contains(recipient));
}

#[test_with::executable(rage)]
#[test]
fn plugin_encrypt() {
    let enc_file = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    let mut process = Command::new(which::which("rage").unwrap())
        .arg("-r")
        .arg(RECIPIENT)
        .arg("-o")
        .arg(enc_file.path())
        .stdin(Stdio::piped())
        .env("PATH", Path::new(PLUGIN_BIN).parent().unwrap())
        .spawn()
        .unwrap();

    // Scope to ensure stdin is closed.
    {
        let mut stdin = process.stdin.take().unwrap();
        stdin.write_all(b"Testing YubiKey encryption").unwrap();
        stdin.flush().unwrap();
    }

    let status = process.wait().unwrap();
    assert_eq!(status.code(), Some(0));
}

#[test_with::env(YUBIKEY_SERIAL, YUBIKEY_SLOT)]
#[test_with::executable(rage)]
#[cfg_attr(all(unix, not(target_os = "macos")), test_with::executable(pcscd))]
#[test]
fn plugin_decrypt() {
    let mut identity_file = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let enc_file = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let plaintext = "Testing YubiKey encryption";

    // Write an identity file corresponding to this YubiKey slot.
    let identity = Command::new(PLUGIN_BIN)
        .arg("--identity")
        .arg("--serial")
        .arg(env::var("YUBIKEY_SERIAL").unwrap())
        .arg("--slot")
        .arg(env::var("YUBIKEY_SLOT").unwrap())
        .output()
        .unwrap();
    assert_eq!(identity.status.code(), Some(0));
    identity_file.write_all(&identity.stdout).unwrap();
    identity_file.flush().unwrap();

    // Encrypt to the YubiKey slot.
    let mut enc_process = Command::new(which::which("rage").unwrap())
        .arg("-e")
        .arg("-i")
        .arg(identity_file.path())
        .arg("-o")
        .arg(enc_file.path())
        .stdin(Stdio::piped())
        .env("PATH", Path::new(PLUGIN_BIN).parent().unwrap())
        .spawn()
        .unwrap();

    // Scope to ensure stdin is closed.
    {
        let mut stdin = enc_process.stdin.take().unwrap();
        stdin.write_all(plaintext.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    let enc_status = enc_process.wait().unwrap();
    assert_eq!(enc_status.code(), Some(0));

    // Decrypt with the YubiKey.
    let dec_process = Command::new(which::which("rage").unwrap())
        .arg("-d")
        .arg("-i")
        .arg(identity_file.path())
        .arg(enc_file.path())
        .stdin(Stdio::piped())
        .env("PATH", Path::new(PLUGIN_BIN).parent().unwrap())
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&dec_process.stderr);
    if !stderr.is_empty() {
        assert!(stderr.contains("age-plugin-yubikey"));
        assert!(stderr.ends_with("...\n"));
    }
    assert_eq!(String::from_utf8_lossy(&dec_process.stdout), plaintext);
}
