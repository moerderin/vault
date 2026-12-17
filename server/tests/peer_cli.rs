//! F6b: the `vault peer ...` CLI drives two real servers (127.0.0.1, ephemeral ports, loopback
//! http) from nothing to `active`. The CLI runs through `cli::run_with` with scripted stdin.
//! Temp dirs only; no outward network.

use std::{
    fs,
    io::Cursor,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use vault::{
    config::hash_token,
    peer::{
        cli::{run_with, Env},
        identity::Identity,
        registry::{PeerStatus, Registry},
    },
};

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "admin-token-for-cli-tests-0123456789";

struct Srv {
    dir: PathBuf,
    url: String,
    host: String,
}

async fn srv(label: &str) -> Srv {
    let dir = std::env::temp_dir().join(format!("vault-peercli-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(
        dir.join("vault.toml"),
        format!(
            "[peer]\nallow_http_loopback = true\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[users]]\nname = \"sam\"\n\n\
             [[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n",
            hash_token(ADMIN)
        ),
    )
    .unwrap();
    let app = vault::http::app(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Srv { dir, url: format!("http://{host}"), host }
}

impl Srv {
    /// Run the CLI against this server; returns (exit code, stdout, stderr).
    async fn cli(&self, args: &[&str], stdin: &str) -> (i32, String, String) {
        let mut a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        a.extend(["--url".to_string(), self.url.clone()]);
        let stdin = stdin.to_string();
        tokio::task::spawn_blocking(move || {
            let env = Env { url: None, token: Some(ADMIN.to_string()) };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&a, &env, &mut Cursor::new(stdin.into_bytes()), &mut out, &mut err);
            (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        })
        .await
        .unwrap()
    }

    fn registry(&self) -> Registry {
        Registry::load(&self.dir).unwrap()
    }

    fn fingerprint(&self) -> String {
        Identity::load_or_create(&self.dir).unwrap().fingerprint_groups()
    }
}

fn invite_line(out: &str) -> String {
    out.lines().find(|l| l.starts_with("vault-invite-v1.")).expect("invite line in output").to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_pairs_two_instances_to_active() {
    let a = srv("a").await;
    let b = srv("b").await;

    // A: invite. The output shows the fingerprint in 4-character groups.
    let (code, out, err) = a.cli(&["invite", "--expires", "6h"], "").await;
    assert_eq!(code, 0, "{err}");
    let invite = invite_line(&out);
    assert!(out.contains(&a.fingerprint()), "grouped fingerprint shown: {out}");
    assert_eq!(a.registry().invites.len(), 1);

    // B: accept. The fingerprint is typed at the prompt (what A's admin read out).
    let (code, out, err) = b.cli(&["accept", &invite, "--alias", "alpha"], &format!("{}\n", a.fingerprint())).await;
    assert_eq!(code, 0, "{err}\n{out}");
    assert!(out.contains(&a.fingerprint()) && out.contains("Handshake sent"), "{out}");
    assert_eq!(b.registry().peer(&a.host).unwrap().status, PeerStatus::Pending);
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Pending);

    // A: the list shows B pending, with its fingerprint in groups.
    let (code, out, _) = a.cli(&["list"], "").await;
    assert_eq!(code, 0);
    assert!(out.contains(&b.host) && out.contains("pending") && out.contains(&b.fingerprint()), "{out}");

    // A: approve with a scripted check (--fingerprint) and --yes, plus an alias.
    let (code, out, err) = a.cli(&["approve", &b.host, "--fingerprint", &b.fingerprint(), "--yes", "--alias", "bob"], "").await;
    assert_eq!(code, 0, "{err}\n{out}");
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Active);
    assert_eq!(a.registry().peer(&b.host).unwrap().alias, "bob");
    assert_eq!(b.registry().peer(&a.host).unwrap().status, PeerStatus::Active, "established reached B");
    assert_eq!(b.registry().peer(&a.host).unwrap().alias, "alpha");

    // list --format json, alias change.
    let (code, out, _) = b.cli(&["list", "--format", "json"], "").await;
    assert_eq!(code, 0);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap()["peers"][0]["status"], "active");
    let (code, _, err) = b.cli(&["alias", &a.host, "alpha2"], "").await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(b.registry().peer(&a.host).unwrap().alias, "alpha2");

    // revoke asks first: "n" cancels, "y" revokes.
    let (code, _, err) = a.cli(&["revoke", &b.host], "n\n").await;
    assert_eq!(code, 1);
    assert!(err.contains("cancelled"), "{err}");
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Active);
    let (code, _, err) = a.cli(&["revoke", &b.host], "y\n").await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Revoked);
}

#[tokio::test(flavor = "multi_thread")]
async fn approve_prompt_checks_the_typed_fingerprint_and_yes_flag_skips_prompts() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (_, out, _) = a.cli(&["invite"], "").await;
    let invite = invite_line(&out);
    // Scripts: --yes alone trusts the shown fingerprint (and says so).
    let (code, out, err) = b.cli(&["accept", &invite, "--yes"], "").await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("WARNING"), "{out}");
    // A wrong typed fingerprint is refused locally; B's identity is untouched and A stays pending.
    let (code, _, err) = a.cli(&["approve", &b.host], "0000 1111 2222 3333\n").await;
    assert_eq!(code, 1);
    assert!(err.contains("does not match"), "{err}");
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Pending);
    // Empty input aborts too.
    let (code, _, _) = a.cli(&["approve", &b.host], "\n").await;
    assert_eq!(code, 1);
    // The right one typed at the prompt activates.
    let (code, _, err) = a.cli(&["approve", &b.host], &format!("{}\n", b.fingerprint())).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Active);
    // Already active: refused with a clear message.
    let (code, _, err) = a.cli(&["approve", &b.host, "--yes"], "").await;
    assert_eq!(code, 1);
    assert!(err.contains("only pending"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_with_wrong_fingerprint_makes_no_network_call() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (_, out, _) = a.cli(&["invite"], "").await;
    let invite = invite_line(&out);
    let (code, _, err) = b.cli(&["accept", &invite, "--fingerprint", "dead beef"], "").await;
    assert_eq!(code, 1);
    assert!(err.contains("does not match"), "{err}");
    assert_eq!(a.registry().invites.len(), 1, "the invite was not used");
    assert!(a.registry().peers.is_empty() && b.registry().peers.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn named_options_unknown_values_and_bad_setup_are_rejected_with_the_valid_list() {
    let a = srv("a").await;
    let (code, _, err) = a.cli(&["invite", "--expires", "2h"], "").await;
    assert_eq!(code, 2);
    assert!(err.contains("valid options: 1h, 6h, 24h"), "{err}");
    let (code, _, err) = a.cli(&["list", "--format", "xml"], "").await;
    assert_eq!(code, 2);
    assert!(err.contains("table, json"), "{err}");
    let (code, _, err) = a.cli(&["list", "--bogus"], "").await;
    assert_eq!(code, 2);
    assert!(err.contains("valid options here"), "{err}");
    let (code, _, err) = a.cli(&["frobnicate"], "").await;
    assert_eq!(code, 2);
    assert!(err.contains("valid commands"), "{err}");

    // No token, a non-admin or wrong token, and plain http to a non-loopback host.
    let run = |args: Vec<String>, token: Option<&str>| {
        let env = Env { url: None, token: token.map(str::to_string) };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&args, &env, &mut Cursor::new(Vec::new()), &mut out, &mut err);
        (code, String::from_utf8(err).unwrap())
    };
    let url = a.url.clone();
    let (code, err) = tokio::task::spawn_blocking({
        let url = url.clone();
        move || run(vec!["list".into(), "--url".into(), url], None)
    })
    .await
    .unwrap();
    assert_eq!((code, err.contains("VAULT_TOKEN")), (2, true), "{err}");
    let (code, err) = tokio::task::spawn_blocking(move || run(vec!["list".into(), "--url".into(), url], Some("not-a-real-token-xxxxxxxxxxxxxxxxxxxxxxxx"))).await.unwrap();
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("unauthorized"), "{err}");
    let (code, err) = tokio::task::spawn_blocking(move || run(vec!["list".into(), "--url".into(), "http://example.com:8787".into()], Some("tok"))).await.unwrap();
    assert_eq!(code, 2);
    assert!(err.contains("loopback"), "{err}");
}
