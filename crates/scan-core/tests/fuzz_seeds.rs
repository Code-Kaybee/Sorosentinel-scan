//! Seed inputs for the `scan` and `parse` fuzz targets, built from the same
//! byte builders as the tests so no binary is committed. `make fuzz-seeds`
//! sets SCAN_FUZZ_SEEDS_DIR and this test writes one `<name>.wasm` per seed
//! there; without it the test still replays every seed.

mod common;

use common::{module, name, section};
use scan_core::{KnownBadHashes, ScanError, scan};

fn valid_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let header = b"\0asm\x01\0\0\0".to_vec();

    let mut spec_only = header.clone();
    let mut custom = Vec::new();
    name("contractspecv0", &mut custom);
    section(0, custom, &mut spec_only);

    vec![
        ("empty_module", header),
        ("spec_only", spec_only),
        // Imports ledger.update_current_contract_wasm (`l`.`6`): upgradeable.
        ("upgradeable", module(&[("l", "6")], &[], &[])),
    ]
}

fn with_header(tail: &[u8]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    bytes.extend_from_slice(tail);
    bytes
}

/// Minimal hostile headers: truncated preambles and oversized LEB128 varints.
/// Each is far under 256 bytes so every CI fuzz replay starts from them.
fn hostile_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        // Truncated magic and version.
        ("truncated_magic", b"\0as".to_vec()),
        ("magic_only", b"\0asm".to_vec()),
        ("truncated_version", b"\0asm\x01\0".to_vec()),
        // Header, then a section length cut off mid-varint (continuation bit set).
        ("truncated_section_length", with_header(&[0x01, 0x80])),
        // Type section claims a 3-byte body but carries one byte.
        ("truncated_section_body", with_header(&[0x01, 0x03, 0x60])),
        // Section length encoded in six bytes: longer than any u32 varint.
        (
            "overlong_section_length",
            with_header(&[0x01, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]),
        ),
        // Section length of u32::MAX (~4 GiB) with no body behind it.
        (
            "huge_section_length",
            with_header(&[0x01, 0xff, 0xff, 0xff, 0xff, 0x0f]),
        ),
        // Type section whose count varint claims u32::MAX types in five bytes.
        (
            "huge_type_count",
            with_header(&[0x01, 0x05, 0xff, 0xff, 0xff, 0xff, 0x0f]),
        ),
    ]
}

#[test]
fn fuzz_seeds_scan_and_are_written_on_request() {
    let valid = valid_seeds();
    for (seed, bytes) in &valid {
        assert!(
            scan(bytes, &KnownBadHashes::default()).is_ok(),
            "seed {seed} no longer scans"
        );
    }

    let hostile = hostile_seeds();
    assert!(
        hostile.len() >= 5,
        "only {} hostile header seeds",
        hostile.len()
    );
    for (seed, bytes) in &hostile {
        assert!(
            bytes.len() < 256,
            "hostile seed {seed} is {} bytes",
            bytes.len()
        );
        assert_eq!(
            scan(bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "hostile seed {seed} must be rejected without panicking"
        );
    }

    if let Some(dir) = std::env::var_os("SCAN_FUZZ_SEEDS_DIR") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (seed, bytes) in valid.iter().chain(hostile.iter()) {
            std::fs::write(dir.join(format!("{seed}.wasm")), bytes).unwrap();
        }
    }
}

/// Every parser entry point named in AGENTS.md §7b — full scan, WASM parse,
/// `contractspecv0` and `contractenvmetav0` — needs a fuzz target in
/// `fuzz/Cargo.toml`, and each declared target needs its source file on disk.
/// Without this check a target could be renamed or dropped and `make fuzz`
/// would silently stop exercising that parser path.
#[test]
fn every_parser_entry_point_has_a_fuzz_target() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest_path = root.join("fuzz/Cargo.toml");
    let manifest = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("{manifest_path:?}: {e}"));

    // Read `[[bin]]` name/path pairs without adding a TOML dependency.
    let mut targets: Vec<(String, String)> = Vec::new();
    let mut name = String::new();
    let mut path = String::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            if in_bin {
                targets.push((std::mem::take(&mut name), std::mem::take(&mut path)));
            }
            in_bin = line == "[[bin]]";
            continue;
        }
        if !in_bin {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "name" => name = value.to_owned(),
                "path" => path = value.to_owned(),
                _ => {}
            }
        }
    }
    if in_bin {
        targets.push((name, path));
    }

    let names: Vec<&str> = targets.iter().map(|(n, _)| n.as_str()).collect();
    for required in ["scan", "parse", "spec", "env_meta"] {
        assert!(
            names.contains(&required),
            "no fuzz target named {required:?}: {names:?}"
        );
    }
    for (name, path) in &targets {
        assert!(
            !name.is_empty() && !path.is_empty(),
            "incomplete [[bin]]: {name:?} {path:?}"
        );
        let source = root.join("fuzz").join(path);
        assert!(
            source.is_file(),
            "fuzz target {name:?} points at missing {source:?}"
        );
    }
}
