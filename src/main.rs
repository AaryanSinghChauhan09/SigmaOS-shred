#![forbid(unsafe_code)]
//! shred — CLI front-end: getopt_long emulation + option parsing,
//! faithful to GNU coreutils shred.c main().

use sigmaos_shred::{
    quote_locale, quotef, set_prog, wipe_stdout, wipefile, Options, RandErr, RandIntSource,
    RemoveMethod,
};
use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

const VERSION: &[u8] = b"shred (GNU coreutils) 9.4
Copyright (C) 2023 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Colin Plumb.
";

fn help_text() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"Usage: ");
    v.extend_from_slice(&prog_name());
    v.extend_from_slice(
        br#" [OPTION]... FILE...
Overwrite the specified FILE(s) repeatedly, in order to make it harder
for even very expensive hardware probing to recover the data.

If FILE is -, shred standard output.

Mandatory arguments to long options are mandatory for short options too.
  -f, --force    change permissions to allow writing if necessary
  -n, --iterations=N  overwrite N times instead of the default (3)
      --random-source=FILE  get random bytes from FILE
  -s, --size=N   shred this many bytes (suffixes like K, M, G accepted)
  -u             deallocate and remove file after overwriting
      --remove[=HOW]  like -u but give control on HOW to delete;  See below
  -v, --verbose  show progress
  -x, --exact    do not round file sizes up to the next full block;
                   this is the default for non-regular files
  -z, --zero     add a final overwrite with zeros to hide shredding
      --help        display this help and exit
      --version     output version information and exit

Delete FILE(s) if --remove (-u) is specified.  The default is not to remove
the files because it is common to operate on device files like /dev/hda,
and those files usually should not be removed.
The optional HOW parameter indicates how to remove a directory entry:
'unlink' => use a standard unlink call.
'wipe' => also first obfuscate bytes in the name.
'wipesync' => also sync each obfuscated byte to the device.
The default mode is 'wipesync', but note it can be expensive.

CAUTION: shred assumes the file system and hardware overwrite data in place.
Although this is common, many platforms operate otherwise.  Also, backups
and mirrors may contain unremovable copies that will let a shredded file
be recovered later.  See the GNU coreutils manual for details.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/shred>
or available locally via: info '(coreutils) shred invocation'
"#,
    );
    with_translation_note_bytes(v)
}

/// emit_ancillary_info translation-bugs note placement.
fn with_translation_note_bytes(mut out: Vec<u8>) -> Vec<u8> {
    if !sigmaos_shred::lc_messages_is_en() {
        let marker = b"\nFull documentation";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail = out.split_off(i + 1);
            out.extend_from_slice(
                b"Report any translation bugs to <https://translationproject.org/team/>\n",
            );
            out.extend_from_slice(&tail);
        }
    }
    out
}

fn prog_name() -> Vec<u8> {
    // gnulib error() prints program_invocation_name: argv[0] verbatim.
    let a0 = std::env::args_os().next().unwrap_or_default();
    a0.as_bytes().to_vec()
}

fn stderr_write(b: &[u8]) {
    let _ = io::stderr().write_all(b);
}

fn diag(msg: &[u8]) {
    let mut m = prog_name();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
}

fn try_help() -> Vec<u8> {
    let mut m = b"Try '".to_vec();
    m.extend_from_slice(&prog_name());
    m.extend_from_slice(b" --help' for more information.\n");
    m
}

fn usage_fail(msg: Option<&[u8]>) -> ! {
    if let Some(m) = msg {
        diag(m);
    }
    stderr_write(&try_help());
    std::process::exit(1);
}

// ---------------------------------------------------------------------------
// argmatch for --remove=HOW
// ---------------------------------------------------------------------------

const REMOVE_ARGS: &[&str] = &["unlink", "wipe", "wipesync"];
const REMOVE_VALS: &[i32] = &[1, 2, 3];

fn argmatch(arg: &[u8]) -> isize {
    let mut matchind: isize = -1;
    let mut ambiguous = false;
    for (i, name) in REMOVE_ARGS.iter().enumerate() {
        let nb = name.as_bytes();
        if nb.len() >= arg.len() && &nb[..arg.len()] == arg {
            if nb.len() == arg.len() {
                return i as isize;
            } else if matchind == -1 {
                matchind = i as isize;
            } else if REMOVE_VALS[matchind as usize] != REMOVE_VALS[i] {
                ambiguous = true;
            }
        }
    }
    if ambiguous {
        -2
    } else {
        matchind
    }
}

fn xargmatch_remove(arg: &[u8]) -> RemoveMethod {
    let res = argmatch(arg);
    if res >= 0 {
        return match res {
            0 => RemoveMethod::Unlink,
            1 => RemoveMethod::Wipe,
            _ => RemoveMethod::Wipesync,
        };
    }
    let mut m = prog_name();
    m.extend_from_slice(b": ");
    if res == -2 {
        m.extend_from_slice(b"ambiguous argument ");
    } else {
        m.extend_from_slice(b"invalid argument ");
    }
    m.extend_from_slice(&quote_locale(arg));
    m.extend_from_slice(b" for ");
    m.extend_from_slice(&quote_locale(b"--remove"));
    m.push(b'\n');
    stderr_write(&m);
    let mut v = b"Valid arguments are:".to_vec();
    for n in REMOVE_ARGS {
        v.extend_from_slice(b"\n  - ");
        v.extend_from_slice(&quote_locale(n.as_bytes()));
    }
    v.push(b'\n');
    stderr_write(&v);
    stderr_write(&try_help());
    std::process::exit(1);
}

// ---------------------------------------------------------------------------
// getopt_long emulation: optstring "fn:s:uvxz", permuting.
// ---------------------------------------------------------------------------

struct LongOpt {
    name: &'static str,
    has_arg: u8, // 0 none, 1 required, 2 optional
    val: u8,     // short option char or 255 for pseudo
}

const LONGS: &[LongOpt] = &[
    LongOpt {
        name: "exact",
        has_arg: 0,
        val: b'x',
    },
    LongOpt {
        name: "force",
        has_arg: 0,
        val: b'f',
    },
    LongOpt {
        name: "iterations",
        has_arg: 1,
        val: b'n',
    },
    LongOpt {
        name: "size",
        has_arg: 1,
        val: b's',
    },
    LongOpt {
        name: "random-source",
        has_arg: 1,
        val: 255,
    },
    LongOpt {
        name: "remove",
        has_arg: 2,
        val: b'u',
    },
    LongOpt {
        name: "verbose",
        has_arg: 0,
        val: b'v',
    },
    LongOpt {
        name: "zero",
        has_arg: 0,
        val: b'z',
    },
    LongOpt {
        name: "help",
        has_arg: 0,
        val: 254,
    },
    LongOpt {
        name: "version",
        has_arg: 0,
        val: 253,
    },
];

/// Returns (option_char, optarg_bytes, consumed_args) or exits.
/// `i` is index into argv (argv[0] excluded); returns new i.
fn next_option(
    args: &[OsString],
    i: usize,
    optarg_out: &mut Option<Vec<u8>>,
) -> Result<(u8, usize), Option<Vec<u8>>> {
    let a = args[i].as_bytes();
    *optarg_out = None;
    if a.len() >= 3 && a[0] == b'-' && a[1] == b'-' {
        // long option
        let body = &a[2..];
        let (name, attached) = match body.iter().position(|&c| c == b'=') {
            Some(p) => (&body[..p], Some(body[p + 1..].to_vec())),
            None => (body, None),
        };
        let matches: Vec<&LongOpt> = LONGS
            .iter()
            .filter(|l| l.name.as_bytes().starts_with(name))
            .collect();
        if matches.is_empty() {
            let mut m = b"unrecognized option '--".to_vec();
            m.extend_from_slice(body);
            m.push(b'\'');
            return Err(Some(m));
        }
        if matches.len() > 1 {
            // exact match wins over prefix ambiguity
            if let Some(exact) = matches.iter().find(|l| l.name.as_bytes() == name) {
                let lo = *exact;
                return long_dispatch(lo, attached, args, i, optarg_out);
            }
            let mut m = b"option '--".to_vec();
            m.extend_from_slice(body);
            m.extend_from_slice(b"' is ambiguous; possibilities:");
            for mm in &matches {
                m.extend_from_slice(b" '--");
                m.extend_from_slice(mm.name.as_bytes());
                m.push(b'\'');
            }
            return Err(Some(m));
        }
        let lo = matches[0];
        return long_dispatch(lo, attached, args, i, optarg_out);
    }
    // not an option — caller treats as operand
    Err(None)
}

fn long_dispatch(
    lo: &LongOpt,
    attached: Option<Vec<u8>>,
    args: &[OsString],
    i: usize,
    optarg_out: &mut Option<Vec<u8>>,
) -> Result<(u8, usize), Option<Vec<u8>>> {
    match lo.has_arg {
        0 => {
            if attached.is_some() {
                let mut m = b"option '--".to_vec();
                m.extend_from_slice(lo.name.as_bytes());
                m.extend_from_slice(b"' doesn't allow an argument");
                return Err(Some(m));
            }
            Ok((lo.val, i))
        }
        1 => {
            if let Some(v) = attached {
                *optarg_out = Some(v);
                Ok((lo.val, i))
            } else if i + 1 < args.len() {
                *optarg_out = Some(args[i + 1].as_bytes().to_vec());
                Ok((lo.val, i + 1))
            } else {
                let mut m = b"option '--".to_vec();
                m.extend_from_slice(lo.name.as_bytes());
                m.extend_from_slice(b"' requires an argument");
                Err(Some(m))
            }
        }
        _ => {
            // optional argument: only via '='
            *optarg_out = attached;
            Ok((lo.val, i))
        }
    }
}

fn main() -> ExitCode {
    let argv0 = std::env::args_os().next().unwrap_or_default();
    set_prog(argv0.as_bytes());
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let mut flags = Options::default();
    let mut random_source: Option<Vec<u8>> = None;
    let mut files: Vec<Vec<u8>> = Vec::new();

    let posix = std::env::var_os("POSIXLY_CORRECT").is_some();
    let mut seen_operand = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_bytes();
        // operand?
        let is_opt = a.len() >= 2 && a[0] == b'-' && !(a.len() == 1);
        if a == b"--" {
            for f in &args[i + 1..] {
                files.push(f.as_bytes().to_vec());
            }
            break;
        }
        if !is_opt || (posix && seen_operand) {
            files.push(a.to_vec());
            seen_operand = true;
            i += 1;
            continue;
        }

        // Handle option. For short clusters we must process char-by-char;
        // emulate getopt by rewriting: if cluster has >1 char after '-',
        // split into sub-args is complex — instead handle inline.
        if a.len() >= 3 && a[0] == b'-' && a[1] == b'-' {
            let mut optarg = None;
            match next_option(&args, i, &mut optarg) {
                Ok((c, ni)) => {
                    apply_opt(c, optarg, &mut flags, &mut random_source);
                    if c == 254 {
                        let _ = io::stdout().write_all(&help_text());
                        return ExitCode::SUCCESS;
                    }
                    if c == 253 {
                        let _ = io::stdout().write_all(VERSION);
                        return ExitCode::SUCCESS;
                    }
                    i = ni + 1;
                }
                Err(Some(m)) => usage_fail(Some(&m)),
                Err(None) => unreachable!(),
            }
            continue;
        }

        // short option(s): process cluster manually
        let mut j = 1usize;
        while j < a.len() {
            let c = a[j];
            let mut optarg: Option<Vec<u8>> = None;
            let mut ni = i;
            match c {
                b'f' => flags.force = true,
                b'v' => flags.verbose = true,
                b'x' => flags.exact = true,
                b'z' => flags.zero_fill = true,
                b'u' => flags.remove_file = RemoveMethod::Wipesync,
                b'n' | b's' => {
                    if j + 1 < a.len() {
                        optarg = Some(a[j + 1..].to_vec());
                    } else if i + 1 < args.len() {
                        optarg = Some(args[i + 1].as_bytes().to_vec());
                        ni = i + 1;
                    } else {
                        let mut m = b"option requires an argument -- '".to_vec();
                        m.push(c);
                        m.push(b'\'');
                        usage_fail(Some(&m));
                    }
                }
                _ => {
                    let mut m = b"invalid option -- '".to_vec();
                    m.push(c);
                    m.push(b'\'');
                    usage_fail(Some(&m));
                }
            }
            if c == b'n' || c == b's' {
                let v = optarg.unwrap();
                if c == b'n' {
                    flags.n_iterations = num_or_die(
                        &v,
                        0,
                        (usize::MAX / 4) as u64,
                        b"invalid number of passes",
                        false,
                    );
                } else {
                    flags.size =
                        num_or_die(&v, 0, i64::MAX as u64, b"invalid file size", true) as i64;
                }
                i = ni;
                break; // rest of cluster was the arg
            }
            j += 1;
        }
        i += 1;
    }

    if files.is_empty() {
        diag(b"missing file operand");
        usage_fail(None);
    }

    // randint_all_new(random_source, SIZE_MAX)
    let rs = match RandIntSource::new(random_source.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            let mut m = prog_name();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(random_source.as_deref().unwrap_or(b"getrandom")));
            m.extend_from_slice(b": ");
            m.extend_from_slice(
                io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(0))
                    .to_string()
                    .split(" (os error")
                    .next()
                    .unwrap_or("")
                    .as_bytes(),
            );
            m.push(b'\n');
            stderr_write(&m);
            return ExitCode::from(1);
        }
    };
    let mut rs = rs;

    let mut ok = true;
    for f in &files {
        let qname = quotef(f);
        let r = if f == b"-" {
            wipe_stdout(&qname, &mut rs, &flags)
        } else {
            wipefile(f, &qname, &mut rs, &flags)
        };
        match r {
            Ok(v) => ok &= v,
            Err(RandErr::EndOfFile) => {
                let mut m = prog_name();
                m.extend_from_slice(b": ");
                m.extend_from_slice(&quote_locale(
                    random_source.as_deref().unwrap_or(b"getrandom"),
                ));
                m.extend_from_slice(b": end of file");
                m.push(b'\n');
                stderr_write(&m);
                return ExitCode::from(1);
            }
            Err(RandErr::Read(e)) => {
                let mut m = prog_name();
                m.extend_from_slice(b": ");
                m.extend_from_slice(&quote_locale(
                    random_source.as_deref().unwrap_or(b"getrandom"),
                ));
                m.extend_from_slice(b": read error: ");
                m.extend_from_slice(
                    e.to_string()
                        .split(" (os error")
                        .next()
                        .unwrap_or("")
                        .as_bytes(),
                );
                m.push(b'\n');
                stderr_write(&m);
                return ExitCode::from(1);
            }
        }
    }

    ExitCode::from(if ok { 0 } else { 1 })
}

fn apply_opt(
    c: u8,
    optarg: Option<Vec<u8>>,
    flags: &mut Options,
    random_source: &mut Option<Vec<u8>>,
) {
    match c {
        b'f' => flags.force = true,
        b'v' => flags.verbose = true,
        b'x' => flags.exact = true,
        b'z' => flags.zero_fill = true,
        b'u' => {
            flags.remove_file = match &optarg {
                None => RemoveMethod::Wipesync,
                Some(v) => xargmatch_remove(v),
            };
        }
        b'n' => {
            flags.n_iterations = num_or_die(
                optarg.as_deref().unwrap_or(b""),
                0,
                (usize::MAX / 4) as u64,
                b"invalid number of passes",
                false,
            );
        }
        b's' => {
            flags.size = num_or_die(
                optarg.as_deref().unwrap_or(b""),
                0,
                i64::MAX as u64,
                b"invalid file size",
                true,
            ) as i64;
        }
        255 => {
            let v = optarg.unwrap_or_default();
            if let Some(prev) = random_source {
                if *prev != v {
                    diag(b"multiple random sources specified");
                    std::process::exit(1);
                }
            } else {
                *random_source = Some(v);
            }
        }
        254 | 253 => {}
        _ => unreachable!(),
    }
}

/// xdectoint/xnumtoint wrapper: prints the GNU diagnostic and exits 1.
fn num_or_die(s: &[u8], min: u64, max: u64, err: &[u8], base0: bool) -> u64 {
    let r = if base0 {
        sigmaos_shred::xnumtoumax(s, 0, min, max, b"cbBkKMGTPEZYRQ0", err)
    } else {
        sigmaos_shred::xdectoumax(s, min, max, err)
    };
    match r {
        Ok(v) => v,
        Err(e) => {
            let mut m = prog_name();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&e.msg);
            if let Some(en) = e.errno {
                m.extend_from_slice(b": ");
                m.extend_from_slice(errno_text(en).as_slice());
            }
            m.push(b'\n');
            stderr_write(&m);
            std::process::exit(1);
        }
    }
}

fn errno_text(errno: i32) -> Vec<u8> {
    let s = io::Error::from_raw_os_error(errno).to_string();
    match s.rfind(" (os error") {
        Some(i) => s.as_bytes()[..i].to_vec(),
        None => s.into_bytes(),
    }
}
