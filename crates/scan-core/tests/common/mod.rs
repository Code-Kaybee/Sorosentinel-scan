//! Synthetic modules are assembled byte by byte, so no real contract (and no
//! malware) is needed to exercise every indicator and hostile path. Each test
//! binary compiles this module and uses only part of it.
#![allow(dead_code)]

pub fn leb(mut n: u32, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

pub fn name(s: &str, out: &mut Vec<u8>) {
    leb(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

pub fn section(id: u8, body: Vec<u8>, out: &mut Vec<u8>) {
    out.push(id);
    leb(body.len() as u32, out);
    out.extend(body);
}

/// A valid core module: function imports of type () -> (), exported no-op
/// functions, and custom sections at the end.
pub fn module(imports: &[(&str, &str)], exports: &[&str], customs: &[(&str, &[u8])]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    if !imports.is_empty() {
        let mut b = Vec::new();
        leb(imports.len() as u32, &mut b);
        for (module, field) in imports {
            name(module, &mut b);
            name(field, &mut b);
            b.extend([0x00, 0x00]); // func, type 0
        }
        section(2, b, &mut m);
    }
    if !exports.is_empty() {
        let mut funcs = Vec::new();
        leb(exports.len() as u32, &mut funcs);
        funcs.extend(std::iter::repeat_n(0u8, exports.len()));
        section(3, funcs, &mut m);
        let mut ex = Vec::new();
        leb(exports.len() as u32, &mut ex);
        for (i, e) in exports.iter().enumerate() {
            name(e, &mut ex);
            ex.push(0x00);
            leb((imports.len() + i) as u32, &mut ex);
        }
        section(7, ex, &mut m);
        let mut code = Vec::new();
        leb(exports.len() as u32, &mut code);
        for _ in exports {
            code.extend([2, 0, 0x0b]); // size, no locals, end
        }
        section(10, code, &mut m);
    }
    for (n, data) in customs {
        let mut b = Vec::new();
        name(n, &mut b);
        b.extend_from_slice(data);
        section(0, b, &mut m);
    }
    m
}

/// How the exported function's body dispatches its call. The two table forms are
/// distinct opcodes (`0x11` and `0x13`), so a detector that reads only one of them
/// is provably evadable, and both shapes are needed as fixtures.
#[derive(Clone, Copy)]
pub enum Dispatch {
    /// Body returns without dispatching.
    Direct,
    CallIndirect,
    ReturnCallIndirect,
}

/// One local function exported as `invoke`, whose body dispatches as `dispatch`
/// says. A `contractspecv0` section and a `("d", "_")`-shaped import list are
/// present so the dispatch is the only variable between fixtures. A table section
/// is declared so the indirect forms validate; no element segment is needed,
/// because nothing executes the module.
pub fn module_dispatch(imports: &[(&str, &str)], dispatch: Dispatch) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    if !imports.is_empty() {
        let mut b = Vec::new();
        leb(imports.len() as u32, &mut b);
        for (module, field) in imports {
            name(module, &mut b);
            name(field, &mut b);
            b.extend([0x00, 0x00]); // func, type 0
        }
        section(2, b, &mut m);
    }
    // The local function's index follows the imports, so the export points at
    // `imports.len()`.
    section(3, vec![1, 0x00], &mut m);
    section(4, vec![1, 0x70, 0x00, 0x01], &mut m); // one funcref table, min 1
    let mut ex = Vec::new();
    leb(1, &mut ex);
    name("invoke", &mut ex);
    ex.push(0x00); // export kind: func
    leb(imports.len() as u32, &mut ex);
    section(7, ex, &mut m);

    // Body: no locals, then either `end` or a table dispatch. The dispatch pops an
    // i32 index, so `i32.const 0` is what makes the indirect forms validate.
    let mut contents = vec![0x00u8];
    let opcode = match dispatch {
        Dispatch::Direct => None,
        Dispatch::CallIndirect => Some(0x11),
        Dispatch::ReturnCallIndirect => Some(0x13),
    };
    if let Some(opcode) = opcode {
        contents.extend([0x41, 0x00, opcode, 0x00, 0x00]);
    }
    contents.push(0x0b);
    let mut code = Vec::new();
    leb(1, &mut code); // one function body
    leb(contents.len() as u32, &mut code);
    code.extend_from_slice(&contents);
    section(10, code, &mut m);

    let mut spec = Vec::new();
    name(scan_core::detectors::SPEC_SECTION, &mut spec);
    section(0, spec, &mut m);
    m
}

/// Builds a deterministic ~200 KiB valid Soroban-shaped core WASM module in
/// memory (no binary fixture committed). Includes host imports, 24 local
/// functions (~48 KiB of valid instructions), linear memory + ~152 KiB data
/// segment, `contractenvmetav0` (protocol 23), and `contractspecv0`.
pub fn realistic_200kb_module() -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();

    // 1. Type section: one type `() -> ()`.
    section(1, vec![1, 0x60, 0, 0], &mut m);

    // 2. Import section: 6 Soroban host function imports.
    let imports = [
        ("l", "0"),
        ("l", "_"),
        ("a", "0"),
        ("d", "_"),
        ("x", "0"),
        ("x", "1"),
    ];
    let mut imp = Vec::new();
    leb(imports.len() as u32, &mut imp);
    for (mod_name, field_name) in imports {
        name(mod_name, &mut imp);
        name(field_name, &mut imp);
        imp.extend([0x00, 0x00]); // func, type 0
    }
    section(2, imp, &mut m);

    // 3. Function section: 24 local functions of type 0.
    let local_funcs: usize = 24;
    let mut funcs = Vec::new();
    leb(local_funcs as u32, &mut funcs);
    funcs.extend(std::iter::repeat_n(0u8, local_funcs));
    section(3, funcs, &mut m);

    // 4. Memory section: 1 memory, min 4 pages (256 KiB).
    section(5, vec![1, 0x00, 0x04], &mut m);

    // 5. Export section: 12 exported functions + exported linear memory (13 total).
    let exported_funcs: usize = 12;
    let mut ex = Vec::new();
    leb((exported_funcs + 1) as u32, &mut ex);
    for i in 0..exported_funcs {
        name(&format!("fn_{i}"), &mut ex);
        ex.push(0x00); // func
        leb((imports.len() + i) as u32, &mut ex);
    }
    name("memory", &mut ex);
    ex.extend([0x02, 0x00]); // memory index 0
    section(7, ex, &mut m);

    // 6. Code section: 24 valid bodies (~2 KiB each, ~48 KiB total).
    // Each body repeats `i32.const 1; drop` (3 bytes) 680 times + locals + end.
    let mut code = Vec::new();
    leb(local_funcs as u32, &mut code);
    let mut body = Vec::with_capacity(1 + 680 * 3 + 1);
    body.push(0x00); // 0 local decls
    for _ in 0..680 {
        body.extend([0x41, 0x01, 0x1a]); // i32.const 1; drop
    }
    body.push(0x0b); // end
    for _ in 0..local_funcs {
        leb(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
    }
    section(10, code, &mut m);

    // 7. Data section: 1 active segment at offset 0 with 155_000 deterministic bytes.
    let data_len: usize = 155_000;
    let mut data_sec = Vec::with_capacity(data_len + 16);
    leb(1, &mut data_sec); // 1 data segment
    data_sec.push(0x00); // active, memory 0
    data_sec.extend([0x41, 0x00, 0x0b]); // i32.const 0; end
    leb(data_len as u32, &mut data_sec);
    for i in 0..data_len {
        data_sec.push(((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8);
    }
    section(11, data_sec, &mut m);

    // 8. Custom section: contractenvmetav0 (protocol 23, pre_release 0).
    let mut env_meta = Vec::new();
    name(scan_core::meta::ENV_META_SECTION, &mut env_meta);
    for word in [0u32, 23, 0] {
        env_meta.extend(word.to_be_bytes());
    }
    section(0, env_meta, &mut m);

    // 9. Custom section: contractspecv0.
    let mut spec = Vec::new();
    name(scan_core::detectors::SPEC_SECTION, &mut spec);
    section(0, spec, &mut m);

    m
}

/// Empty `contractspecv0` custom section used by minimal fixture builders.
pub const SPEC_CUSTOM: (&str, &[u8]) = (scan_core::detectors::SPEC_SECTION, b"");

/// Every Soroban host-import `(module, function)` pair documented in
/// `scan_core::detectors` (verified against `rs-soroban-env` v30.0.0).
pub const SOROBAN_HOST_IMPORTS: &[(&str, &str)] = &[
    ("l", "6"), // ledger.update_current_contract_wasm
    ("l", "3"), // ledger.create_contract
    ("l", "e"), // ledger.create_contract_with_constructor
    ("l", "4"), // ledger.create_asset_contract
    ("l", "5"), // ledger.upload_wasm
    ("l", "_"), // ledger.put_contract_data
    ("l", "2"), // ledger.del_contract_data
    ("a", "0"), // address.require_auth
    ("a", "_"), // address.require_auth_for_args
    ("a", "3"), // address.authorize_as_curr_contract
    ("d", "_"), // call.call
    ("d", "0"), // call.try_call
];

/// Builds a valid minimal WASM module containing `imports` and an empty
/// `contractspecv0` custom section.
pub fn module_with_imports(imports: &[(&str, &str)]) -> Vec<u8> {
    module(imports, &[], &[SPEC_CUSTOM])
}

/// Builds a valid minimal WASM module exporting `exports` with an empty
/// `contractspecv0` custom section.
pub fn module_with_exports(exports: &[&str]) -> Vec<u8> {
    module(&[], exports, &[SPEC_CUSTOM])
}

/// Builds a valid minimal WASM module containing `customs` custom sections.
pub fn module_with_customs(customs: &[(&str, &[u8])]) -> Vec<u8> {
    module(&[], &[], customs)
}

/// Encodes a 12-byte `SCEnvMetaEntry` payload for `contractenvmetav0`.
pub fn env_meta_bytes(kind: u32, protocol: u32, pre_release: u32) -> Vec<u8> {
    [kind, protocol, pre_release]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
}
