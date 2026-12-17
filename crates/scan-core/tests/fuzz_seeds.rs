//! Seed inputs for the `scan` and `parse` fuzz targets, built from the same
//! byte builders as the tests so no binary is committed. `make fuzz-seeds`
//! sets SCAN_FUZZ_SEEDS_DIR and this test writes one `<name>.wasm` per seed
//! there; without it the test still replays every seed.

mod common;

use common::{module, name, section};
use scan_core::{KnownBadHashes, ScanError, meta, parse, scan, spec};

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

/// Minimal adversarial WASM modules carrying malformed XDR inside
/// `contractenvmetav0` and `contractspecv0` custom sections. Each seed is well
/// under 512 bytes so every CI fuzz replay exercises the XDR parsers on them.
fn malformed_xdr_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let env_entry = |kind: u32, protocol: u32, pre_release: u32| -> Vec<u8> {
        [kind, protocol, pre_release]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect()
    };

    // 1. Truncated contractenvmetav0 (11 bytes instead of 12).
    let truncated_meta = env_entry(0, 23, 0)[..11].to_vec();

    // 2. Unknown union discriminant in contractenvmetav0 (kind = 99).
    let unknown_meta_arm = env_entry(99, 23, 0);

    // 3. Valid 12-byte contractenvmetav0 with 4 trailing garbage bytes.
    let mut trailing_meta = env_entry(0, 23, 0);
    trailing_meta.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    // 4. Duplicate contractenvmetav0 sections claiming different protocols.
    let meta_p23 = env_entry(0, 23, 0);
    let meta_p29 = env_entry(0, 29, 0);

    // 5. Unknown SCSpecEntry discriminant in contractspecv0.
    let unknown_spec_kind = 255u32.to_be_bytes().to_vec();

    // 6. SCSpecFunctionV0 claiming u32::MAX inputs in a tiny body.
    let mut huge_spec_array = Vec::new();
    huge_spec_array.extend(0u32.to_be_bytes()); // ENTRY_FUNCTION
    huge_spec_array.extend(0u32.to_be_bytes()); // empty doc
    huge_spec_array.extend(1u32.to_be_bytes()); // name len = 1
    huge_spec_array.extend_from_slice(b"f\0\0\0"); // padded name
    huge_spec_array.extend(u32::MAX.to_be_bytes()); // hostile input count

    // 7. SCSpecFunctionV0 with Option<Option<...>> nested past MAX_SPEC_DEPTH (16).
    let mut deep_spec_type = Vec::new();
    deep_spec_type.extend(0u32.to_be_bytes()); // ENTRY_FUNCTION
    deep_spec_type.extend(0u32.to_be_bytes()); // empty doc
    deep_spec_type.extend(1u32.to_be_bytes()); // name len = 1
    deep_spec_type.extend_from_slice(b"f\0\0\0");
    deep_spec_type.extend(1u32.to_be_bytes()); // 1 input
    deep_spec_type.extend(0u32.to_be_bytes()); // input doc
    deep_spec_type.extend(1u32.to_be_bytes()); // input name len = 1
    deep_spec_type.extend_from_slice(b"x\0\0\0");
    for _ in 0..20 {
        deep_spec_type.extend(1000u32.to_be_bytes()); // SC_SPEC_TYPE_OPTION
    }
    deep_spec_type.extend(4u32.to_be_bytes()); // U32 leaf
    deep_spec_type.extend(0u32.to_be_bytes()); // 0 outputs

    // 8. SCSpecFunctionV0 with invalid UTF-8 in function name and missing pad.
    let mut bad_utf8_spec = Vec::new();
    bad_utf8_spec.extend(0u32.to_be_bytes()); // ENTRY_FUNCTION
    bad_utf8_spec.extend(0u32.to_be_bytes()); // empty doc
    bad_utf8_spec.extend(2u32.to_be_bytes()); // name len = 2
    bad_utf8_spec.extend_from_slice(&[0xff, 0xfe]); // invalid UTF-8, truncated pad

    vec![
        (
            "env_meta_truncated",
            module(&[], &["f"], &[("contractenvmetav0", &truncated_meta)]),
        ),
        (
            "env_meta_unknown_arm",
            module(&[], &["f"], &[("contractenvmetav0", &unknown_meta_arm)]),
        ),
        (
            "env_meta_trailing_bytes",
            module(&[], &["f"], &[("contractenvmetav0", &trailing_meta)]),
        ),
        (
            "env_meta_duplicate_sections",
            module(
                &[],
                &["f"],
                &[
                    ("contractenvmetav0", &meta_p23),
                    ("contractenvmetav0", &meta_p29),
                ],
            ),
        ),
        (
            "spec_unknown_entry_kind",
            module(&[], &["f"], &[("contractspecv0", &unknown_spec_kind)]),
        ),
        (
            "spec_huge_array_count",
            module(&[], &["f"], &[("contractspecv0", &huge_spec_array)]),
        ),
        (
            "spec_deep_type_nesting",
            module(&[], &["f"], &[("contractspecv0", &deep_spec_type)]),
        ),
        (
            "spec_invalid_utf8_name",
            module(&[], &["f"], &[("contractspecv0", &bad_utf8_spec)]),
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

    let malformed_xdr = malformed_xdr_seeds();
    assert!(
        malformed_xdr.len() >= 5,
        "only {} malformed XDR seeds",
        malformed_xdr.len()
    );
    for (seed, bytes) in &malformed_xdr {
        assert!(
            bytes.len() < 512,
            "malformed XDR seed {seed} is {} bytes",
            bytes.len()
        );
        let parsed =
            parse::parse(bytes).unwrap_or_else(|e| panic!("seed {seed} failed parse: {e}"));
        assert_eq!(
            meta::claim(&parsed.env_meta_bodies),
            None,
            "malformed XDR seed {seed} must not yield an env_meta claim"
        );
        assert_eq!(
            spec::signatures(&parsed.spec_bodies),
            None,
            "malformed XDR seed {seed} must not yield spec signatures"
        );
        let report = scan(bytes, &KnownBadHashes::default())
            .unwrap_or_else(|e| panic!("malformed XDR seed {seed} failed scan: {e}"));
        assert_eq!(
            report.claimed_meta.protocol_version, None,
            "malformed XDR seed {seed} must not claim a protocol version"
        );
        assert!(
            !report
                .indicators
                .iter()
                .any(|i| i.code == "S-OLD-SDK" || i.code == "S-SEP41-DEVIATION"),
            "malformed XDR seed {seed} emitted unexpected claim indicator: {:?}",
            report.indicators
        );
    }

    if let Some(dir) = std::env::var_os("SCAN_FUZZ_SEEDS_DIR") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (seed, bytes) in valid
            .iter()
            .chain(hostile.iter())
            .chain(malformed_xdr.iter())
        {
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
