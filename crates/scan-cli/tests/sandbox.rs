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
        default > 0 && default <= 30,
        "timeout default is {default}s (must be 1..=30)"
    );
}

/// Dry-run check of timeout enforcement: invalid `SCAN_TIMEOUT` values fail
/// fast with exit 2, and a hung container is killed on expiry with
/// `{"error":"timeout"}` on stderr and exit 1.
#[cfg(unix)]
#[test]
fn run_sh_rejects_invalid_timeout_and_kills_hung_container() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let tmp =
        std::env::temp_dir().join(format!("sorosentinel-sandbox-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let wasm = tmp.join("input.wasm");
    std::fs::write(&wasm, b"\0asm\x01\0\0\0").unwrap();

    // 1. Invalid SCAN_TIMEOUT values are rejected before launching docker.
    for bad in ["0", "-1", "abc", "5s"] {
        let out = Command::new("sh")
            .arg(script_path())
            .arg(&wasm)
            .env("SCAN_TIMEOUT", bad)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "SCAN_TIMEOUT={bad:?} should exit 2, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Fake docker binary: `run` sleeps until `kill` sends SIGKILL to it.
    let pid_file = tmp.join("run.pid");
    let kill_log = tmp.join("kill.log");
    let fake_docker = tmp.join("docker");
    let fake_script = format!(
        "#!/bin/sh\n\
         case \"$1\" in\n\
           run)\n\
             echo \"$$\" > '{pid}'\n\
             exec sleep 30\n\
             ;;\n\
           kill)\n\
             echo \"$2\" >> '{log}'\n\
             if [ -f '{pid}' ]; then\n\
               kill -9 \"$(cat '{pid}')\" 2>/dev/null || true\n\
             fi\n\
             exit 0\n\
             ;;\n\
           rm)\n\
             exit 0\n\
             ;;\n\
         esac\n",
        pid = pid_file.display(),
        log = kill_log.display(),
    );
    std::fs::write(&fake_docker, fake_script).unwrap();
    let mut perms = std::fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_docker, perms).unwrap();

    let path_env = format!(
        "{}:{}",
        tmp.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("sh")
        .arg(script_path())
        .arg(&wasm)
        .env("PATH", path_env)
        .env("SCAN_TIMEOUT", "1")
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "timed-out scan must exit 1, stderr: {stderr}"
    );
    assert!(
        stderr.contains(r#"{"error":"timeout"}"#),
        "stderr must report timeout JSON: {stderr}"
    );
    let killed = std::fs::read_to_string(&kill_log).unwrap_or_default();
    assert!(
        killed.contains("sorosentinel-scan-"),
        "docker kill was not invoked on the container: {killed:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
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
