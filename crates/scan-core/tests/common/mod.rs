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
