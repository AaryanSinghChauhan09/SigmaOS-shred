//! Binary-level differential tests vs GNU shred.
//!
//! `--random-source` makes the overwrite bytes fully deterministic, so
//! stdout/stderr/exit status AND the post-shred file contents must be
//! byte-identical to /usr/bin/shred.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn shim_dir(gnu: bool) -> PathBuf {
    static OURS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    static GNU: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let slot = if gnu { &GNU } else { &OURS };
    slot.get_or_init(|| {
        let tag = if gnu { "gnu" } else { "sigmaos" };
        let dir =
            std::env::temp_dir().join(format!("sigmaos-shred-{tag}-shim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("shred");
        let _ = std::fs::remove_file(&link);
        let target = if gnu {
            "/usr/bin/shred"
        } else {
            env!("CARGO_BIN_EXE_shred")
        };
        std::os::unix::fs::symlink(target, &link).unwrap();
        dir
    })
    .clone()
}

static N: AtomicUsize = AtomicUsize::new(0);

/// Fresh working dir containing `data.bin` (the operand) and `rnd.bin`
/// (deterministic random source), plus extra fixture files.
struct Fixture {
    dir: PathBuf,
}

fn fixture(size: usize, extra: &[(&str, &[u8])]) -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "sigmaos-shred-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let rnd = dir.join("rnd.bin");
    // Deterministic pseudo-random bytes (xorshift) — big enough for
    // every pass over the fixture sizes used below.
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut buf = Vec::with_capacity(4 << 20);
    while buf.len() < (4 << 20) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        buf.extend_from_slice(&seed.to_le_bytes());
    }
    std::fs::write(&rnd, &buf).unwrap();
    std::fs::write(dir.join("data.bin"), vec![0xABu8; size]).unwrap();
    for (name, content) in extra {
        std::fs::write(dir.join(name), content).unwrap();
    }
    Fixture { dir }
}

struct Run {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run `shred` (resolved via PATH shim so argv[0] is "shred" for both)
/// in `dir` with the given args.
fn run_shred(shim: &Path, dir: &Path, args: &[String]) -> Run {
    let child = Command::new("shred")
        .args(args)
        .current_dir(dir)
        .env("PATH", format!("{}:/usr/bin:/bin", shim.display()))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code(),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

/// Compare GNU vs ours on identical fixture trees. `setup` creates the
/// per-side dir contents (called with the dir path); args are relative
/// to the dir. Returns assertion failure description or None.
fn compare(
    size: usize,
    extra: &[(&str, &[u8])],
    args: &[&str],
    setup: Option<fn(&Path)>,
) -> Option<String> {
    let gfix = fixture(size, extra);
    let ofix = fixture(size, extra);
    if let Some(s) = setup {
        s(&gfix.dir);
        s(&ofix.dir);
    }
    // Normalize: args reference "data.bin"/"rnd.bin" relative names so
    // stderr is identical; file operand is "data.bin".
    let mut gargs: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut oargs = gargs.clone();
    for a in gargs.iter_mut().chain(oargs.iter_mut()) {
        if a == "@DATA@" {
            *a = "data.bin".to_string();
        }
        if a == "@RND@" {
            *a = "rnd.bin".to_string();
        }
    }
    let g = run_shred(&shim_dir(true), &gfix.dir, &gargs);
    let o = run_shred(&shim_dir(false), &ofix.dir, &oargs);

    // Post-run tree comparison: relative paths -> bytes (or absence).
    fn tree(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "rnd.bin" {
                continue;
            }
            let p = e.path();
            let bytes = if p.is_file() {
                Some(std::fs::read(&p).unwrap())
            } else {
                None
            };
            v.push((name, bytes));
        }
        v.sort();
        v
    }
    let gt = tree(&gfix.dir);
    let ot = tree(&ofix.dir);

    if g.code != o.code || g.stdout != o.stdout || g.stderr != o.stderr || gt != ot {
        return Some(format!(
            "args {:?}\n  gnu: code={:?} out={:?} err={:?}\n  our: code={:?} out={:?} err={:?}\n  gnu tree={:?}\n  our tree={:?}",
            args,
            g.code,
            String::from_utf8_lossy(&g.stdout),
            String::from_utf8_lossy(&g.stderr),
            o.code,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
            gt.iter().map(|(n, b)| (n.clone(), b.as_ref().map(|x| x.len()))).collect::<Vec<_>>(),
            ot.iter().map(|(n, b)| (n.clone(), b.as_ref().map(|x| x.len()))).collect::<Vec<_>>(),
        ));
    }
    let _ = (&gfix, &ofix);
    None
}

#[test]
fn gnu_differential_matrix() {
    if !Path::new("/usr/bin/shred").exists() {
        return;
    }
    let cases: &[(&[&str], usize)] = &[
        (&["-n", "0", "@DATA@", "--random-source=@RND@"], 100),
        (&["-n", "1", "@DATA@", "--random-source=@RND@"], 100),
        (&["-n", "3", "@DATA@", "--random-source=@RND@"], 1000),
        (&["-n", "5", "-z", "@DATA@", "--random-source=@RND@"], 777),
        (&["-n", "25", "@DATA@", "--random-source=@RND@"], 4096),
        (&["-n", "1", "-x", "@DATA@", "--random-source=@RND@"], 5000),
        (
            &["-n", "2", "-s", "100", "@DATA@", "--random-source=@RND@"],
            300,
        ),
        (
            &["-n", "1", "-s", "1K", "@DATA@", "--random-source=@RND@"],
            100,
        ),
        (&["-v", "-n", "2", "@DATA@", "--random-source=@RND@"], 2048),
        (
            &["-v", "-n", "1", "-z", "@DATA@", "--random-source=@RND@"],
            513,
        ),
        (&["-n", "0", "-z", "@DATA@", "--random-source=@RND@"], 4096),
        (&["-n", "40", "@DATA@", "--random-source=@RND@"], 1500),
        (&["-n", "60", "@DATA@", "--random-source=@RND@"], 300),
        (&["-n", "100", "@DATA@", "--random-source=@RND@"], 100),
        (&["-u", "-n", "1", "@DATA@", "--random-source=@RND@"], 500),
        (
            &[
                "--remove=unlink",
                "-n",
                "1",
                "@DATA@",
                "--random-source=@RND@",
            ],
            500,
        ),
        (
            &[
                "--remove=wipe",
                "-n",
                "1",
                "@DATA@",
                "--random-source=@RND@",
            ],
            500,
        ),
        (
            &["-v", "-u", "-n", "1", "@DATA@", "--random-source=@RND@"],
            500,
        ),
        (
            &[
                "-v",
                "--remove=wipe",
                "-n",
                "1",
                "@DATA@",
                "--random-source=@RND@",
            ],
            500,
        ),
        (
            &[
                "--remove=wipesync",
                "-n",
                "1",
                "@DATA@",
                "--random-source=@RND@",
            ],
            500,
        ),
        // error paths
        (&["-n", "x", "@DATA@", "--random-source=@RND@"], 100),
        (
            &[
                "-n",
                "99999999999999999999999999",
                "@DATA@",
                "--random-source=@RND@",
            ],
            100,
        ),
        (
            &["-n", "1", "-s", "-5", "@DATA@", "--random-source=@RND@"],
            100,
        ),
        (
            &["-n", "1", "-s", "10Q", "@DATA@", "--random-source=@RND@"],
            100,
        ),
        (&["-n", "1K", "@DATA@", "--random-source=@RND@"], 100),
        (&["-n", "010", "@DATA@", "--random-source=@RND@"], 100),
        (
            &[
                "--remove=bogus",
                "-n",
                "1",
                "@DATA@",
                "--random-source=@RND@",
            ],
            100,
        ),
        (
            &["--remove=", "-n", "1", "@DATA@", "--random-source=@RND@"],
            100,
        ),
        (
            &["--remove=wi", "-n", "1", "@DATA@", "--random-source=@RND@"],
            100,
        ),
        (&["--r", "@DATA@", "--random-source=@RND@"], 100),
        (&["--unrecognized", "@DATA@", "--random-source=@RND@"], 100),
        (&["--=x", "@DATA@", "--random-source=@RND@"], 100),
        (&["--foo=bar", "@DATA@", "--random-source=@RND@"], 100),
        (&["-q", "@DATA@", "--random-source=@RND@"], 100),
        (&["-n", "@DATA@", "--random-source=@RND@"], 100),
        (&["--random-source=nosuchfile", "-n", "1", "@DATA@"], 100),
        (&["--help"], 0),
        (&["--version"], 0),
        (&[], 0),
    ];
    let mut failures = Vec::new();
    for (args, size) in cases {
        if let Some(msg) = compare(*size, &[], args, None) {
            failures.push(msg);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn gnu_differential_remove_collisions() {
    if !Path::new("/usr/bin/shred").exists() {
        return;
    }
    // Pre-create names that collide with the obfuscation sequence so
    // incname() must walk forward.
    let setup = |dir: &Path| {
        for n in ["0", "00", "000", "0000"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
    };
    let cases: &[(&[&str], usize)] = &[
        (&["-u", "-n", "1", "@DATA@", "--random-source=@RND@"], 100),
        (
            &[
                "--remove=wipe",
                "-n",
                "1",
                "@DATA@",
                "--random-source=@RND@",
            ],
            100,
        ),
        (
            &["-v", "-u", "-n", "1", "@DATA@", "--random-source=@RND@"],
            100,
        ),
    ];
    let mut failures = Vec::new();
    for (args, size) in cases {
        if let Some(msg) = compare(*size, &[], args, Some(setup)) {
            failures.push(msg);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
fn gnu_differential_misc_files() {
    if !Path::new("/usr/bin/shred").exists() {
        return;
    }
    let mut failures = Vec::new();
    // directory operand
    let setup_dir = |dir: &Path| {
        std::fs::create_dir(dir.join("adir")).unwrap();
    };
    if let Some(msg) = compare(
        0,
        &[],
        &["-n", "1", "adir", "--random-source=@RND@"],
        Some(setup_dir),
    ) {
        failures.push(msg);
    }
    // missing file
    if let Some(msg) = compare(
        0,
        &[],
        &["-n", "1", "nosuch", "--random-source=@RND@"],
        None,
    ) {
        failures.push(msg);
    }
    // /dev/null char device — needs a finite random source or both
    // sides loop forever (GNU behaviour: unknown size => write until
    // ENOSPC, which /dev/null never returns).
    if let Some(msg) = compare(
        0,
        &[],
        &["-n", "1", "/dev/null", "--random-source=@RND@"],
        None,
    ) {
        failures.push(msg);
    }
    // multiple operands, one bad
    if let Some(msg) = compare(
        100,
        &[],
        &["-n", "1", "@DATA@", "nosuchfile2", "--random-source=@RND@"],
        None,
    ) {
        failures.push(msg);
    }
    // operand permutation: option after file
    if let Some(msg) = compare(
        100,
        &[],
        &["@DATA@", "-v", "-n", "1", "--random-source=@RND@"],
        None,
    ) {
        failures.push(msg);
    }
    // clustered short options
    if let Some(msg) = compare(100, &[], &["-vn1", "@DATA@", "--random-source=@RND@"], None) {
        failures.push(msg);
    }
    // POSIXLY_CORRECT stops option parsing at first operand
    // (handled via env in run_shred? not supported — skip env variant)
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
