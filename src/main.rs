#![forbid(unsafe_code)]
use sigmaos_shred::{shred_file, ShredOpts};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: shred [OPTION]... FILE...\n\nOverwrite the specified FILE(s) repeatedly with patterns to make\nit harder to recover the data.\n\n  -f, --force           change permissions to allow writing if necessary\n  -n, --iterations=N    overwrite N times instead of the default (3)\n  -s, --size=N          shred this many bytes\n  -u, --remove          truncate and remove file after overwriting\n  -v, --verbose         show progress\n  -x, --exact           do not round file size up to the next full block\n  -z, --zero            add a final overwrite with zeros\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    let mut o = ShredOpts {
        iterations: 3,
        ..Default::default()
    };
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-u" | "--remove" => o.remove = true,
            "-z" | "--zero" => o.zero = true,
            "-f" | "--force" | "-v" | "--verbose" | "-x" | "--exact" => {}
            "-n" | "--iterations" => {
                i += 1;
                if i < args.len() {
                    o.iterations = args[i].parse().unwrap_or(3);
                }
            }
            "-s" | "--size" => {
                i += 1;
                if i < args.len() {
                    o.size = args[i]
                        .parse::<u64>()
                        .ok()
                        .or_else(|| args[i].parse::<u64>().ok());
                    if o.size.is_none() {
                        // try suffix parse
                        let s = &args[i];
                        let mult = if s.ends_with('K') {
                            1024
                        } else if s.ends_with('M') {
                            1024 * 1024
                        } else {
                            1
                        };
                        o.size = s
                            .trim_end_matches(['K', 'M'])
                            .parse::<u64>()
                            .ok()
                            .map(|n| n * mult);
                    }
                }
            }
            s if s.starts_with("--iterations=") => o.iterations = s[13..].parse().unwrap_or(3),
            s if s.starts_with("--size=") => {
                let v = &s[7..];
                o.size = v.parse().ok().or_else(|| {
                    let mult = if v.ends_with('K') {
                        1024u64
                    } else if v.ends_with('M') {
                        1024 * 1024
                    } else {
                        1
                    };
                    v.trim_end_matches(['K', 'M'])
                        .parse::<u64>()
                        .ok()
                        .map(|n| n * mult)
                });
            }
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("shred: invalid option -- '{}'", &s[1..2]);
                eprintln!("Try 'shred --help' for more information.");
                return ExitCode::from(1);
            }
            _ => files.push(a.clone()),
        }
        i += 1;
    }
    if files.is_empty() {
        eprintln!("shred: missing operand");
        eprintln!("Try 'shred --help' for more information.");
        return ExitCode::from(1);
    }
    let mut status = ExitCode::SUCCESS;
    for f in &files {
        match shred_file(f, &o) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("shred: {f}: {e}");
                status = ExitCode::from(1);
            }
        }
    }
    status
}
