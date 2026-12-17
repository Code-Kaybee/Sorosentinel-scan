//! The sandbox is the only thing standing between hostile WASM and the host, so
//! its isolation is checked against the arguments the script really passes to
//! docker, not against a comment that claims them. `sandbox/README.md` lists the
//! guarantees; this test is what keeps them true.

use std::path::PathBuf;

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sandbox/run.sh")
}

fn script() -> String {
    let path = script_path();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"))
}

/// The script's arguments with comments dropped and quotes removed, so
/// `--flag=value` and `--flag value` — the same thing to docker — both match.
fn args() -> Vec<String> {
    let mut out = Vec::new();
    for line in script().lines() {
        let code = line.split('#').next().unwrap_or("");
        for token in code.split_whitespace() {
            let token = token.trim_matches('"');
            match token.split_once('=') {
                Some((flag, value)) => out.extend([flag.to_owned(), value.to_owned()]),
                None => out.push(token.to_owned()),
            }
        }
    }
    out
}

fn flag_is(args: &[String], flag: &str, value: &str) -> bool {
    args.iter()
        .position(|a| a == flag)
        .is_some_and(|i| args.get(i + 1).is_some_and(|v| v == value))
}

/// A cap only counts if it is a number: an empty or unbounded value would leave
/// the container free to grow while still looking configured.
fn numeric_cap(args: &[String], flag: &str, max: f64) -> bool {
    args.iter().position(|a| a == flag).is_some_and(|i| {
        args.get(i + 1).is_some_and(|v| {
            v.trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse::<f64>()
                .is_ok_and(|n| n > 0.0 && n <= max)
        })
    })
}

#[test]
fn the_sandbox_script_is_present() {
    assert!(
        script_path().is_file(),
        "{} must exist",
        script_path().display()
    );
}

/// The isolation the README promises, flag by flag.
#[test]
fn run_sh_enforces_every_isolation_flag() {
    let a = args();
    assert!(a.iter().any(|t| t == "docker"), "{a:?}");
    assert!(a.iter().any(|t| t == "run"), "not a docker run: {a:?}");
    assert!(
        flag_is(&a, "--network", "none"),
        "--network none is missing: {a:?}"
    );
    assert!(a.iter().any(|t| t == "--read-only"), "{a:?}");
    assert!(
        flag_is(&a, "--cap-drop", "ALL"),
        "--cap-drop ALL is missing: {a:?}"
    );
    assert!(
        flag_is(&a, "--security-opt", "no-new-privileges"),
        "--security-opt no-new-privileges is missing: {a:?}"
    );
    assert!(
        a.iter().any(|t| t == "seccomp"),
        "no seccomp profile is attached: {a:?}"
    );
    assert!(
        numeric_cap(&a, "--memory", 4096.0),
        "--memory must be a bounded size: {a:?}"
    );
    assert!(
        numeric_cap(&a, "--cpus", 8.0),
        "--cpus must be a positive count: {a:?}"
    );
    assert!(
        numeric_cap(&a, "--pids-limit", 4096.0),
        "--pids-limit must be a positive count: {a:?}"
    );
    // Swap has to be capped too, or a memory limit only slows the escape.
    assert!(
        numeric_cap(&a, "--memory-swap", 4096.0),
        "--memory-swap must be bounded: {a:?}"
    );
}

/// Root inside the container is root on the mounted paths as far as the kernel
/// is concerned, so the README's "non-root user" guarantee is checked too.
#[test]
fn run_sh_runs_the_container_as_a_non_root_user() {
    let a = args();
    let uid = a
        .iter()
        .position(|t| t == "--user")
        .and_then(|i| a.get(i + 1))
        .and_then(|v| v.split(':').next())
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or_else(|| panic!("--user <uid>:<gid> is missing: {a:?}"));
    assert_ne!(uid, 0, "the container must not run as root");
}

/// A hang is a denial of service on whoever is waiting for the scan, so the
/// timeout has to actually kill the container rather than only exist as a knob.
#[test]
fn run_sh_bounds_the_scan_with_a_timeout() {
    let text = script();
    assert!(
        text.contains("SCAN_TIMEOUT"),
        "SCAN_TIMEOUT no longer drives the run"
    );
    assert!(
        text.contains("docker kill"),
        "nothing kills a scan that overruns the timeout"
    );
    let digits: String = text
        .split("SCAN_TIMEOUT:-")
        .nth(1)
        .unwrap_or("")
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let default: u32 = digits
        .parse()
        .unwrap_or_else(|_| panic!("SCAN_TIMEOUT has no numeric default"));
    assert!(
        default > 0 && default <= 300,
        "timeout default is {default}s"
    );
}

/// The profile is passed by an absolute path built from the script's own
/// location, so a missing file fails every scan rather than one host's typo.
#[test]
fn the_seccomp_profile_ships_with_the_repo() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sandbox/seccomp.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    assert!(
        text.contains("\"defaultAction\""),
        "seccomp.json lost its defaultAction"
    );
    assert!(
        script().contains("seccomp="),
        "run.sh no longer attaches a seccomp profile"
    );
}

fn dockerfile_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sandbox/Dockerfile")
}

/// `(base image, instructions)` per `FROM` stage, in file order.
fn dockerfile_stages() -> Vec<(String, Vec<String>)> {
    let path = dockerfile_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let mut stages: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        if words.next().is_some_and(|w| w.eq_ignore_ascii_case("FROM")) {
            let base = words.next().unwrap_or("").to_owned();
            stages.push((base, Vec::new()));
        } else if let Some((_, body)) = stages.last_mut() {
            body.push(line.to_owned());
        }
    }
    stages
}

/// The container must not run as root: `USER` has to be set explicitly in the
/// final stage to a non-root, numeric or named, account.
#[test]
fn dockerfile_runs_the_runtime_stage_as_a_non_root_user() {
    let stages = dockerfile_stages();
    let (_, body) = stages
        .last()
        .unwrap_or_else(|| panic!("{:?} has no FROM stage", dockerfile_path()));
    let user = body
        .iter()
        .rev()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next().is_some_and(|w| w.eq_ignore_ascii_case("USER")) {
                words.next().map(str::to_owned)
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("{:?} sets no USER in the final stage", dockerfile_path()));
    let uid = user.split(':').next().unwrap_or("");
    assert!(
        uid != "0" && !uid.eq_ignore_ascii_case("root"),
        "final stage runs as root: USER {user}"
    );
    assert!(
        uid.parse::<u32>().is_ok_and(|n| n > 0),
        "USER must name a numeric non-root uid, got {user:?}"
    );
}

/// Every base image is pinned by digest so a rebuild cannot silently pick up a
/// different builder, and the runtime stage is `scratch` with no shell or
/// network tools to run.
#[test]
fn dockerfile_uses_a_pinned_builder_and_a_minimal_runtime_stage() {
    let stages = dockerfile_stages();
    assert!(!stages.is_empty(), "Dockerfile has no FROM stage");
    for (base, _) in &stages {
        if base.eq_ignore_ascii_case("scratch") {
            continue;
        }
        let pinned = base.split_once("@sha256:").is_some_and(|(_, digest)| {
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
        });
        assert!(
            pinned,
            "base image {base:?} is not pinned by a full sha256 digest"
        );
    }

    let (base, body) = stages.last().unwrap();
    assert!(
        base.eq_ignore_ascii_case("scratch"),
        "runtime stage must be scratch, found {base:?}"
    );
    const SHELL_TOOLS: [&str; 7] = ["sh", "bash", "ash", "curl", "wget", "apk", "apt-get"];
    for line in body {
        let mut words = line.split_whitespace();
        let instruction = words.next().unwrap_or("");
        assert!(
            !instruction.eq_ignore_ascii_case("RUN"),
            "runtime stage must not run commands: {line}"
        );
        for word in std::iter::once(instruction).chain(words) {
            assert!(
                !SHELL_TOOLS.iter().any(|t| t.eq_ignore_ascii_case(word)),
                "runtime stage references a shell or network tool {word:?}: {line}"
            );
        }
    }
}
