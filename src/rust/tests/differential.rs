//! Differential fuzzing against the Python reference SDK.
//!
//! Random JSON texts (valid ones with random formatting, escapes, numbers,
//! duplicate names, lone surrogates and deep nesting, plus byte-level
//! mutations of them) are given to this crate and to
//! `hornet_cpl.validator.parse_strict` + `hornet_cpl.pel.canonicalize`
//! (run with `python3` and `PYTHONPATH=src/python`). Both must produce the
//! same canonical bytes or the same PEL 2.5 code.
//!
//! One class of disagreement is a known deviation of the Python reference
//! from PEL 2.2 rule 1 and is counted separately, not as a failure: the
//! Python validator accepts some texts that are not RFC 8259 JSON text
//! (it strips Unicode whitespace around the document with `str.strip`, and
//! its syntax check for documents deeper than the limit accepts raw control
//! characters inside strings). The helper detects that class exactly: the
//! case is excluded only when Rust says `invalid_json` and Python's own
//! `json.loads` (RFC 8259 whitespace and string rules) also rejects the text.
//!
//! Environment: `HCPL_FUZZ_CASES` (default 4000) and `HCPL_FUZZ_SEED`.
//! The test is skipped (with a message) when `python3` or the Python SDK is
//! not available; set `HCPL_REQUIRE_PYTHON=1` to make that a failure.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};

use common::Rng;
use hornet_cpl::pel::{self, canonicalize, parse_strict};

const HELPER: &str = r#"
import json, sys
from hornet_cpl import pel
from hornet_cpl.validator import parse_strict
from hornet_cpl.signing import PELError
out = []
for line in sys.stdin:
    data = bytes.fromhex(line.strip())
    try:
        value = parse_strict(data)
        result = "ok " + pel.canonicalize(value).hex()
    except PELError as exc:
        result = "err " + exc.code
    try:
        json.loads(data.decode("utf-8"))
        loads = "1"
    except Exception:
        loads = "0"
    out.append(result + " " + loads)
sys.stdout.write("\n".join(out) + "\n")
"#;

fn ws(rng: &mut Rng, out: &mut String) {
    if rng.chance(20) {
        for _ in 0..=rng.below(3) {
            out.push(*rng.pick(&[' ', '\t', '\n', '\r']));
        }
    }
}

fn gen_string(rng: &mut Rng, out: &mut String) {
    out.push('"');
    for _ in 0..rng.below(8) {
        match rng.below(14) {
            0..=4 => out.push(char::from(b'a' + rng.below(26) as u8)),
            5 => out.push_str(
                rng.pick::<&str>(&[r#"\""#, r"\\", r"\/", r"\b", r"\f", r"\n", r"\r", r"\t"]),
            ),
            6 => {
                let c = rng.below(0x80);
                out.push_str(&format!("\\u{:04x}", c));
            }
            7 => {
                let c = rng.below(0xD800);
                if rng.chance(50) {
                    out.push_str(&format!("\\u{:04X}", c));
                } else {
                    out.push_str(&format!("\\u{:04x}", c));
                }
            }
            8 => {
                // A surrogate pair, escaped.
                let hi = 0xD800 + rng.below(0x400);
                let lo = 0xDC00 + rng.below(0x400);
                out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
            }
            9 => {
                if rng.chance(15) {
                    // A lone or reversed surrogate.
                    let s = 0xD800 + rng.below(0x800);
                    out.push_str(&format!("\\u{s:04x}"));
                } else {
                    out.push('x');
                }
            }
            10 => out.push(*rng.pick(&[
                'é',
                '€',
                '😀',
                '\u{2028}',
                '\u{2029}',
                '\u{fb33}',
                '\u{ffff}',
                '\u{10ffff}',
                '\u{7f}',
                '\u{80}',
                'ö',
                'Ω',
                '中',
            ])),
            11 => {
                out.push_str(rng.pick::<&str>(&["\\u00e9", "\\u20ac", "\\ud83d\\ude00", "\\uFB33"]))
            }
            12 => out.push(char::from(b'0' + rng.below(10) as u8)),
            _ => out.push(' '),
        }
    }
    out.push('"');
}

fn random_double_text(rng: &mut Rng) -> String {
    loop {
        let v = f64::from_bits(rng.next());
        if v.is_finite() {
            // `{:e}` is exact enough to read back to the same double.
            return if rng.chance(50) {
                format!("{v:e}")
            } else {
                format!("{v:?}")
            };
        }
    }
}

fn gen_number(rng: &mut Rng, out: &mut String) {
    let text = match rng.below(12) {
        0 => rng.below(1000).to_string(),
        1 => format!("-{}", rng.below(100_000)),
        2 => {
            let base: i64 = 9_007_199_254_740_991;
            let delta = rng.below(5) as i64 - 2;
            let v = base + delta;
            if rng.chance(50) {
                format!("-{v}")
            } else {
                v.to_string()
            }
        }
        3 => rng
            .pick(&[
                "0",
                "-0",
                "0.0",
                "-0.0",
                "1.0",
                "1e21",
                "1e20",
                "1E+2",
                "2e-3",
                "1e-7",
                "0.000001",
                "1e400",
                "-1e400",
                "1e-400",
                "5e-324",
                "4.5",
                "123.456",
                "0.30000000000000004",
                "1.5e300",
                "12345678901234567",
                "99999999999999999999",
                "1.7976931348623157e308",
                "1.7976931348623159e308",
                "2.4703282292062327e-324",
                "1424953923781206.25",
                "9007199254740993.0",
                "1e+0",
                "1E-0",
                "100e-2",
            ])
            .to_string(),
        4..=6 => random_double_text(rng),
        7 => format!("{}.{}", rng.below(1000), rng.below(1_000_000)),
        8 => format!("{}e{}", rng.below(100), rng.below(700) as i64 - 350),
        9 => {
            // A long mantissa.
            let digits: String = (0..(20 + rng.below(40)))
                .map(|_| char::from(b'0' + rng.below(10) as u8))
                .collect();
            format!("1{digits}.5e-{}", rng.below(80))
        }
        10 => {
            if rng.chance(30) {
                rng.pick(&["NaN", "Infinity", "-Infinity"]).to_string()
            } else {
                (rng.next() % 10_000_000_000_000_000).to_string()
            }
        }
        _ => format!("{}", (rng.next() >> 11) as f64 / 1024.0),
    };
    out.push_str(&text);
}

fn gen_value(rng: &mut Rng, depth: usize, out: &mut String) {
    let kind = if depth >= 4 {
        rng.below(6)
    } else {
        rng.below(9)
    };
    match kind {
        0 => out.push_str(rng.pick::<&str>(&["null", "true", "false"])),
        1 | 2 => gen_number(rng, out),
        3..=5 => gen_string(rng, out),
        6 | 7 => {
            out.push('[');
            ws(rng, out);
            let n = rng.below(5);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                    ws(rng, out);
                }
                gen_value(rng, depth + 1, out);
                ws(rng, out);
            }
            out.push(']');
        }
        _ => {
            out.push('{');
            ws(rng, out);
            let n = rng.below(5);
            let mut names: Vec<String> = Vec::new();
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                    ws(rng, out);
                }
                let name = if !names.is_empty() && rng.chance(8) {
                    // A duplicate name, possibly spelled with an escape.
                    let prev = rng.pick(&names).clone();
                    if prev == "\"a\"" && rng.chance(50) {
                        "\"\\u0061\"".to_owned()
                    } else {
                        prev
                    }
                } else if rng.chance(30) {
                    rng.pick(&["\"a\"", "\"b\"", "\"\"", "\"é\"", "\"😀\"", "\"\\ufb33\""])
                        .to_string()
                } else {
                    let mut s = String::new();
                    gen_string(rng, &mut s);
                    s
                };
                out.push_str(&name);
                names.push(name);
                ws(rng, out);
                out.push(':');
                ws(rng, out);
                gen_value(rng, depth + 1, out);
                ws(rng, out);
            }
            out.push('}');
        }
    }
}

fn gen_document(rng: &mut Rng) -> Vec<u8> {
    let mut text = String::new();
    ws(rng, &mut text);
    if rng.chance(4) {
        // Around the depth limit (depth 250 to 262).
        let depth = 250 + rng.below(13);
        let (open, close) = if rng.chance(50) {
            ("[", "]")
        } else {
            ("{\"k\":", "}")
        };
        text.push_str(&open.repeat(depth));
        if rng.chance(70) {
            gen_value(rng, 5, &mut text);
        } else {
            text.push_str(if open == "[" { "" } else { "0" });
        }
        text.push_str(&close.repeat(depth));
    } else {
        gen_value(rng, 0, &mut text);
    }
    ws(rng, &mut text);
    let mut bytes = text.into_bytes();
    if rng.chance(30) {
        const ALPHABET: &[u8] = b"{}[],:\"\\ 0123456789eE.+-tfnaulrsINy";
        for _ in 0..=rng.below(3) {
            if bytes.is_empty() {
                break;
            }
            let at = rng.below(bytes.len());
            match rng.below(6) {
                0 | 1 => {
                    bytes.remove(at);
                }
                2 | 3 => bytes.insert(at, *rng.pick(ALPHABET)),
                4 => bytes.truncate(at),
                _ => {
                    let end = (at + 1 + rng.below(8)).min(bytes.len());
                    let slice = bytes[at..end].to_vec();
                    bytes.splice(at..at, slice);
                }
            }
        }
    }
    if rng.chance(1) {
        bytes.splice(0..0, [0xEF, 0xBB, 0xBF]);
    }
    if rng.chance(1) && !bytes.is_empty() {
        let at = rng.below(bytes.len());
        bytes.insert(at, 0x80 + rng.below(0x80) as u8);
    }
    bytes
}

fn rust_result(data: &[u8]) -> String {
    match parse_strict(data) {
        Ok(value) => format!(
            "ok {}",
            pel::hex(&canonicalize(&value).expect("canonicalizable"))
        ),
        Err(err) => format!("err {}", err.code),
    }
}

fn python_available() -> bool {
    let python_dir = common::repo_root().join("src").join("python");
    Command::new("python3")
        .args(["-c", "import hornet_cpl.validator"])
        .env("PYTHONPATH", &python_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_python(inputs: &[Vec<u8>]) -> Vec<(String, bool)> {
    let python_dir = common::repo_root().join("src").join("python");
    let mut child = Command::new("python3")
        .args(["-c", HELPER])
        .env("PYTHONPATH", &python_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    let mut payload = String::new();
    for input in inputs {
        payload.push_str(&pel::hex(input));
        payload.push('\n');
    }
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
    let output = child.wait_with_output().expect("python output");
    writer.join().unwrap().unwrap();
    assert!(output.status.success(), "python helper failed");
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines()
        .map(|line| {
            let (result, loads) = line.rsplit_once(' ').unwrap();
            (result.to_owned(), loads == "1")
        })
        .collect()
}

#[test]
fn differential_against_python() {
    if !python_available() {
        assert!(
            std::env::var("HCPL_REQUIRE_PYTHON").is_err(),
            "python3 with src/python is required"
        );
        eprintln!("SKIPPED: python3 with the hornet_cpl Python SDK is not available");
        return;
    }
    let cases: usize = std::env::var("HCPL_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000);
    let seed: u64 = std::env::var("HCPL_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5eed_c0de_2026_0923);
    let mut rng = Rng(seed | 1);
    let mut inputs: Vec<Vec<u8>> = (0..cases).map(|_| gen_document(&mut rng)).collect();
    // Number formatting: 200 arrays of 100 random doubles each.
    for _ in 0..200 {
        let items: Vec<String> = (0..100).map(|_| random_double_text(&mut rng)).collect();
        inputs.push(format!("[{}]", items.join(",")).into_bytes());
    }
    let python = run_python(&inputs);
    assert_eq!(python.len(), inputs.len());

    let (mut same, mut ok, mut known_python_deviation) = (0usize, 0usize, 0usize);
    let mut codes: std::collections::BTreeMap<String, usize> = Default::default();
    let mut failures = Vec::new();
    for (input, (py, py_loads)) in inputs.iter().zip(&python) {
        let rs = rust_result(input);
        if &rs == py {
            same += 1;
            if rs.starts_with("ok") {
                ok += 1;
            }
            let key = if rs.starts_with("ok") {
                "ok".to_owned()
            } else {
                rs.clone()
            };
            *codes.entry(key).or_default() += 1;
        } else if rs == "err invalid_json" && !py_loads {
            known_python_deviation += 1;
        } else {
            failures.push(format!(
                "input {:?}\n  rust:   {rs}\n  python: {py}",
                String::from_utf8_lossy(input)
            ));
        }
    }
    eprintln!(
        "differential: {} inputs, {same} identical ({ok} canonical, {} rejected), \
         {known_python_deviation} excluded as the known Python rule-1 deviation, {} differing; \
         outcomes {codes:?}",
        inputs.len(),
        same - ok,
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} disagreements:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(same >= 3000, "only {same} compared inputs");
}
