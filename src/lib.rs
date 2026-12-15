//! shred — faithful port of GNU coreutils shred(1).
//!
//! Clean-room reimplementation of shred.c observable behaviour:
//!   - pass scheduling via genpattern() (fixed pattern groups + random
//!     passes shuffled by Bresenham DDA)
//!   - fillpattern() 3-byte-period patterns with per-sector bit flip
//!   - ISAAC PRNG (rand-isaac.c) for random passes and pass ordering;
//!     --random-source reads raw bytes from a file instead
//!   - dopass write loop: unknown-size ENOSPC detection, EIO sector
//!     skip, verbose progress every VERBOSE_UPDATE seconds
//!   - dosync fdatasync/fsync with ignorable errno set
//!   - do_wipefd size rules: block-rounded unless -x, i_size first pass
//!   - wipefd O_APPEND rejection, wipefile -f chmod retry
//!   - wipename rename-obfuscation with RENAME_NOREPLACE + unlink,
//!     --remove[=unlink|wipe|wipesync]
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // gnulib resolves the codeset via setlocale(LC_ALL, "") +
        // nl_langinfo(CODESET); locale names like "en_IN" carry no
        // codeset suffix yet resolve to UTF-8 through the locale
        // archive, so ask `locale charmap` when available and fall
        // back to the environment otherwise.
        if let Ok(out) = std::process::Command::new("locale")
            .arg("charmap")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        {
            if out.status.success() {
                let cs = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
                let cs = cs.trim();
                if cs.contains("UTF-8") || cs.contains("UTF8") {
                    return true;
                }
                if !cs.is_empty() {
                    return false;
                }
            }
        }
        for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
            if let Ok(v) = std::env::var(var) {
                if v.is_empty() {
                    continue;
                }
                let u = v.to_ascii_uppercase();
                return u.contains("UTF-8") || u.contains("UTF8");
            }
        }
        false
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    !ch.is_control()
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}

const HUMAN_CEILING: i32 = 0;
const HUMAN_ROUND_NEAREST: i32 = 1;
const HUMAN_FLOOR: i32 = 2;
const HUMAN_SUPPRESS_POINT_ZERO: i32 = 8;
const HUMAN_AUTOSCALE: i32 = 16;
const HUMAN_BASE_1024: i32 = 32;
const HUMAN_SI: i32 = 128;
const HUMAN_B: i32 = 256;

const POWER_LETTER: &[u8] = b" KMGTPEZYRQ";
const EXPONENT_MAX: usize = POWER_LETTER.len() - 1;

fn style_of(opts: i32) -> i32 {
    opts & (HUMAN_ROUND_NEAREST | HUMAN_FLOOR | HUMAN_CEILING)
}

/// Port of gnulib human_readable covering df's option space.
/// `n` counted in `from` units; output scaled to `to` units.
/// Returns "<num><suffix>" where suffix is the SI letter (+B/iB) if HUMAN_SI.
pub fn human_readable(n: u128, opts: i32, from: u128, to: u128) -> String {
    let style = style_of(opts);
    let base: u128 = if opts & HUMAN_BASE_1024 != 0 {
        1024
    } else {
        1000
    };
    let autoscale = opts & HUMAN_AUTOSCALE != 0;

    let mut amt: u128 = 0;
    let mut tenths: u32 = 0;
    let mut rounding: u32 = 0;
    let mut exact = false;

    if to <= from {
        if from % to == 0 {
            let mult = from / to;
            let a = n.saturating_mul(mult);
            if a / mult == n {
                amt = a;
                exact = true;
            }
        }
    } else if from != 0 && to % from == 0 {
        let divisor = to / from;
        let r10 = (n % divisor) * 10;
        let r2 = (r10 % divisor) * 2;
        amt = n / divisor;
        tenths = (r10 / divisor) as u32;
        rounding = if r2 < divisor {
            u32::from(0 < r2)
        } else {
            2 + u32::from(divisor < r2)
        };
        exact = true;
    }

    if !exact {
        // float fallback with ceiling adjustment
        let val = n as f64 * (from as f64 / to as f64);
        amt = if val < u128::MAX as f64 {
            val.ceil() as u128
        } else {
            u128::MAX
        };
        tenths = 0;
        rounding = 0;
    }

    let mut exponent: i64 = -1;

    if autoscale {
        exponent = 0;
        if base <= amt {
            loop {
                let r10 = (amt % base) * 10 + tenths as u128;
                let r2 = (r10 % base) * 2 + (rounding as u128) / 2;
                amt /= base;
                tenths = (r10 / base) as u32;
                rounding = if r2 < base {
                    u32::from(r2 + rounding as u128 != 0)
                } else {
                    2 + u32::from(base < r2 + rounding as u128)
                };
                exponent += 1;
                if !(base <= amt) || exponent as usize >= EXPONENT_MAX {
                    break;
                }
            }

            if amt < 10 {
                let bump = match style {
                    HUMAN_ROUND_NEAREST => 2 < rounding + (tenths & 1),
                    HUMAN_CEILING => rounding != 0,
                    _ => false,
                };
                if bump {
                    tenths += 1;
                    rounding = 0;
                    if tenths == 10 {
                        amt += 1;
                        tenths = 0;
                    }
                }
                if amt < 10 && (tenths != 0 || opts & HUMAN_SUPPRESS_POINT_ZERO == 0) {
                    let mut s = format!("{amt}.{tenths}");
                    s.push_str(&si_suffix(exponent, opts, base));
                    return s;
                }
            }
        }
    }

    // final bump for the integer path
    let bump = match style {
        HUMAN_ROUND_NEAREST => 5 < tenths as u128 + u128::from((rounding != 0) && (amt & 1) == 1),
        HUMAN_CEILING => tenths != 0 || rounding != 0,
        _ => false,
    };
    if bump {
        amt += 1;
        if autoscale && amt == base && (exponent as usize) < EXPONENT_MAX {
            exponent += 1;
            amt = 1;
        }
    }

    let mut s = amt.to_string();
    if opts & HUMAN_SI != 0 {
        s.push_str(&si_suffix(exponent, opts, base));
    }
    s
}

fn si_suffix(exponent: i64, opts: i32, base: u128) -> String {
    let exp = if exponent < 0 { 0 } else { exponent };
    let mut out = String::new();
    if exp != 0 || opts & HUMAN_B != 0 {
        if opts & 64 != 0 {
            out.push(' ');
        }
        if exp != 0 {
            let c = if base == 1000 && exp == 1 {
                b'k'
            } else if (exp as usize) < POWER_LETTER.len() {
                POWER_LETTER[exp as usize]
            } else {
                b'?'
            };
            out.push(c as char);
        }
        if opts & HUMAN_B != 0 {
            if base == 1024 && exp != 0 {
                out.push('i');
            }
            out.push('B');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// ISAAC PRNG (lib/rand-isaac.c, 64-bit variant: ISAAC_BITS=64, WORDS=256)
// ---------------------------------------------------------------------------

const ISAAC_WORDS_LOG: u32 = 8;
const ISAAC_WORDS: usize = 1 << ISAAC_WORDS_LOG; // 256
const ISAAC_BYTES: usize = ISAAC_WORDS * 8; // 2048

type IsaacWord = u64;

struct IsaacState {
    m: [IsaacWord; ISAAC_WORDS],
    a: IsaacWord,
    b: IsaacWord,
    c: IsaacWord,
}

/// `just()` — mask to ISAAC_BITS; identity for 64-bit words.
#[inline]
fn isaac_just(x: IsaacWord) -> IsaacWord {
    x
}

/// `ind()` — m[(x >> 3) & (ISAAC_WORDS - 1)] for 64-bit words.
#[inline]
fn isaac_ind(m: &[IsaacWord; ISAAC_WORDS], x: IsaacWord) -> IsaacWord {
    m[((x >> 3) & (ISAAC_WORDS as u64 - 1)) as usize]
}

#[allow(clippy::too_many_arguments)]
fn isaac_mix(
    a: &mut IsaacWord,
    b: &mut IsaacWord,
    c: &mut IsaacWord,
    d: &mut IsaacWord,
    e: &mut IsaacWord,
    f: &mut IsaacWord,
    g: &mut IsaacWord,
    h: &mut IsaacWord,
) {
    *a = a.wrapping_sub(*e);
    *f ^= isaac_just(*h) >> 9;
    *h = h.wrapping_add(*a);
    *b = b.wrapping_sub(*f);
    *g ^= *a << 9;
    *a = a.wrapping_add(*b);
    *c = c.wrapping_sub(*g);
    *h ^= isaac_just(*b) >> 23;
    *b = b.wrapping_add(*c);
    *d = d.wrapping_sub(*h);
    *a ^= *c << 15;
    *c = c.wrapping_add(*d);
    *e = e.wrapping_sub(*a);
    *b ^= isaac_just(*d) >> 14;
    *d = d.wrapping_add(*e);
    *f = f.wrapping_sub(*b);
    *c ^= *e << 20;
    *e = e.wrapping_add(*f);
    *g = g.wrapping_sub(*c);
    *d ^= isaac_just(*f) >> 17;
    *f = f.wrapping_add(*g);
    *h = h.wrapping_sub(*d);
    *e ^= *g << 14;
    *g = g.wrapping_add(*h);
}

/// ISAAC_MIX: per group of 8, accumulate seed words, scramble, store.
#[allow(clippy::too_many_arguments)]
fn isaac_mix_pass(
    s: &mut IsaacState,
    seed: &[IsaacWord; ISAAC_WORDS],
    a: &mut IsaacWord,
    b: &mut IsaacWord,
    c: &mut IsaacWord,
    d: &mut IsaacWord,
    e: &mut IsaacWord,
    f: &mut IsaacWord,
    g: &mut IsaacWord,
    h: &mut IsaacWord,
) {
    for i in (0..ISAAC_WORDS).step_by(8) {
        *a = a.wrapping_add(seed[i]);
        *b = b.wrapping_add(seed[i + 1]);
        *c = c.wrapping_add(seed[i + 2]);
        *d = d.wrapping_add(seed[i + 3]);
        *e = e.wrapping_add(seed[i + 4]);
        *f = f.wrapping_add(seed[i + 5]);
        *g = g.wrapping_add(seed[i + 6]);
        *h = h.wrapping_add(seed[i + 7]);
        isaac_mix(a, b, c, d, e, f, g, h);
        s.m[i] = *a;
        s.m[i + 1] = *b;
        s.m[i + 2] = *c;
        s.m[i + 3] = *d;
        s.m[i + 4] = *e;
        s.m[i + 5] = *f;
        s.m[i + 6] = *g;
        s.m[i + 7] = *h;
    }
}

/// `isaac_refill` — produce ISAAC_WORDS words.
fn isaac_refill(s: &mut IsaacState) -> [IsaacWord; ISAAC_WORDS] {
    let mut result = [0u64; ISAAC_WORDS];
    let mut a = s.a;
    s.c = s.c.wrapping_add(1);
    let mut b = s.b.wrapping_add(s.c);
    const HALF: usize = ISAAC_WORDS / 2;

    // First half: m[j] reads m[j+HALF]; second half reads m[j-HALF].
    for j in 0..ISAAC_WORDS {
        let m_off = if j < HALF { j + HALF } else { j - HALF };
        let mix = match j % 4 {
            0 => !(a ^ a.wrapping_shl(21)),
            1 => a ^ (isaac_just(a) >> 5),
            2 => a ^ a.wrapping_shl(12),
            _ => a ^ (isaac_just(a) >> 33),
        };
        a = mix.wrapping_add(s.m[m_off]);
        let x = s.m[j];
        let y = isaac_ind(&s.m, x).wrapping_add(a).wrapping_add(b);
        s.m[j] = y;
        let r = isaac_just(isaac_ind(&s.m, y >> ISAAC_WORDS_LOG).wrapping_add(x));
        b = r;
        result[j] = r;
    }

    s.a = a;
    s.b = b;
    result
}

/// `isaac_seed` — scramble s->m into the generator state.
fn isaac_seed(s: &mut IsaacState) {
    let mut a: IsaacWord = 0x647c4677a2884b7c;
    let mut b: IsaacWord = 0xb9f8b322c73ac862;
    let mut c: IsaacWord = 0x8c0ea5053d4712a0;
    let mut d: IsaacWord = 0xb29b2e824a595524;
    let mut e: IsaacWord = 0x82f053db8355e0ce;
    let mut f: IsaacWord = 0x48fe4a0fa5a09315;
    let mut g: IsaacWord = 0xae985bf2cbfc89ed;
    let mut h: IsaacWord = 0x98f5704f6c44c0ab;

    let seed = s.m;
    isaac_mix_pass(
        s, &seed, &mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g, &mut h,
    );
    let seed = s.m;
    isaac_mix_pass(
        s, &seed, &mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g, &mut h,
    );

    s.a = 0;
    s.b = 0;
    s.c = 0;
}

// ---------------------------------------------------------------------------
// randread / randint (lib/randread.c, lib/randint.c)
// ---------------------------------------------------------------------------

/// Failure while consuming random data; GNU's randread error handler
/// prints a diagnostic and exits.
#[derive(Debug)]
pub enum RandErr {
    /// EOF on a --random-source file ("end of file", errno 0).
    EndOfFile,
    /// Read error on a --random-source file.
    Read(io::Error),
}

pub struct IsaacBuf {
    state: IsaacState,
    /// Number of undelivered bytes at the END of `data`.
    buffered: usize,
    data: [u8; ISAAC_BYTES],
}

/// `struct randread_source`.
#[allow(clippy::large_enum_variant)]
pub enum RandRead {
    /// `--random-source=FILE`: raw bytes come from this file.
    File { file: File, name: Vec<u8> },
    /// No source: ISAAC PRNG seeded from a getrandom nonce.
    Isaac(IsaacBuf),
}

impl RandRead {
    /// `randread_new(name, SIZE_MAX)`.
    pub fn new(name: Option<&[u8]>) -> Result<RandRead, io::Error> {
        match name {
            Some(n) => {
                let path = std::str::from_utf8(n)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid utf-8"))?;
                let file = File::open(path)?;
                Ok(RandRead::File {
                    file,
                    name: n.to_vec(),
                })
            }
            None => {
                let mut mbytes = vec![0u8; ISAAC_BYTES];
                rustix::rand::getrandom(&mut mbytes[..], rustix::rand::GetRandomFlags::empty())
                    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
                let mut m = [0u64; ISAAC_WORDS];
                for (i, chunk) in mbytes.chunks_exact(8).enumerate() {
                    m[i] = u64::from_le_bytes(chunk.try_into().unwrap());
                }
                let mut state = IsaacState {
                    m,
                    a: 0,
                    b: 0,
                    c: 0,
                };
                isaac_seed(&mut state);
                Ok(RandRead::Isaac(IsaacBuf {
                    state,
                    buffered: 0,
                    data: [0u8; ISAAC_BYTES],
                }))
            }
        }
    }

    /// `randread(s, buf, size)`.
    pub fn randread(&mut self, buf: &mut [u8]) -> Result<(), RandErr> {
        match self {
            RandRead::File { file, .. } => {
                let mut done = 0usize;
                while done < buf.len() {
                    match file.read(&mut buf[done..]) {
                        Ok(0) => return Err(RandErr::EndOfFile),
                        Ok(n) => done += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(RandErr::Read(e)),
                    }
                }
                Ok(())
            }
            RandRead::Isaac(ib) => {
                let mut off = 0usize;
                let mut inbytes = ib.buffered;
                while off < buf.len() {
                    if buf.len() - off <= inbytes {
                        let n = buf.len() - off;
                        let start = ISAAC_BYTES - inbytes;
                        buf[off..off + n].copy_from_slice(&ib.data[start..start + n]);
                        ib.buffered = inbytes - n;
                        return Ok(());
                    }
                    buf[off..off + inbytes].copy_from_slice(&ib.data[ISAAC_BYTES - inbytes..]);
                    off += inbytes;
                    let words = isaac_refill(&mut ib.state);
                    for (i, w) in words.iter().enumerate() {
                        ib.data[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
                    }
                    inbytes = ISAAC_BYTES;
                }
                ib.buffered = inbytes;
                Ok(())
            }
        }
    }
}

type Randint = u64;

/// `struct randint_source`.
pub struct RandIntSource {
    source: RandRead,
    randnum: Randint,
    randmax: Randint,
}

impl RandIntSource {
    /// `randint_all_new`.
    pub fn new(name: Option<&[u8]>) -> Result<RandIntSource, io::Error> {
        Ok(RandIntSource {
            source: RandRead::new(name)?,
            randnum: 0,
            randmax: 0,
        })
    }

    #[inline]
    fn shift_left(x: Randint) -> Randint {
        x << 8
    }

    /// `randint_genmax(s, genmax)` — uniform in 0..=genmax.
    pub fn genmax(&mut self, genmax: Randint) -> Result<Randint, RandErr> {
        let mut randnum = self.randnum;
        let mut randmax = self.randmax;
        let choices = genmax.wrapping_add(1);

        loop {
            if randmax < genmax {
                let mut i = 0usize;
                let mut rmax = randmax;
                loop {
                    rmax = Self::shift_left(rmax).wrapping_add(255);
                    i += 1;
                    if rmax >= genmax {
                        break;
                    }
                }
                let mut buf = [0u8; 8];
                self.source.randread(&mut buf[..i])?;

                i = 0;
                loop {
                    randnum = Self::shift_left(randnum).wrapping_add(u64::from(buf[i]));
                    randmax = Self::shift_left(randmax).wrapping_add(255);
                    i += 1;
                    if randmax >= genmax {
                        break;
                    }
                }
            }

            if randmax == genmax {
                self.randnum = 0;
                self.randmax = 0;
                return Ok(randnum);
            } else {
                let excess_choices = randmax.wrapping_sub(genmax);
                let unusable_choices = excess_choices % choices;
                let last_usable_choice = randmax.wrapping_sub(unusable_choices);
                let reduced_randnum = randnum % choices;

                if randnum <= last_usable_choice {
                    self.randnum = randnum / choices;
                    self.randmax = excess_choices / choices;
                    return Ok(reduced_randnum);
                }

                randnum = reduced_randnum;
                randmax = unusable_choices.wrapping_sub(1);
            }
        }
    }

    /// `randint_choose(s, choices)` — uniform in 0..choices-1.
    pub fn choose(&mut self, choices: Randint) -> Result<Randint, RandErr> {
        self.genmax(choices - 1)
    }
}

// ---------------------------------------------------------------------------
// pass patterns (patterns[] and genpattern in shred.c)
// ---------------------------------------------------------------------------

/// Ordered list of pattern groups. Negative k = k random passes;
/// positive k followed by k pattern words; 0 = end (loops to start).
const PATTERNS: &[i32] = &[
    -2, 2, 0x000, 0xFFF, 2, 0x555, 0xAAA, -1, 6, 0x249, 0x492, 0x6DB, 0x924, 0xB6D, 0xDB6, 12,
    0x111, 0x222, 0x333, 0x444, 0x666, 0x777, 0x888, 0x999, 0xBBB, 0xCCC, 0xDDD, 0xEEE, -1, 8,
    0x1000, 0x1249, 0x1492, 0x16DB, 0x1924, 0x1B6D, 0x1DB6, 0x1FFF, 14, 0x1111, 0x1222, 0x1333,
    0x1444, 0x1555, 0x1666, 0x1777, 0x1888, 0x1999, 0x1AAA, 0x1BBB, 0x1CCC, 0x1DDD, 0x1EEE, -1, 0,
];

/// `genpattern(dest, num, s)` — choose pass types, then Bresenham-shuffle.
pub fn genpattern(dest: &mut [i32], num: usize, s: &mut RandIntSource) -> Result<(), RandErr> {
    if num == 0 {
        return Ok(());
    }

    let mut randpasses: usize = 0;
    let mut p = 0usize; // index into PATTERNS
    let mut d = 0usize; // dest index
    let mut n = num; // passes remaining

    // Stage 1: choose the passes to use.
    loop {
        let mut k = PATTERNS[p];
        p += 1;
        if k == 0 {
            p = 0; // loop back to the beginning
            k = PATTERNS[p];
            p += 1;
        }
        if k < 0 {
            // -k random passes
            let kk = (-k) as usize;
            if kk >= n {
                randpasses += n;
                break;
            }
            randpasses += kk;
            n -= kk;
        } else {
            let kk = k as usize;
            if kk <= n {
                // Full block of patterns.
                for _ in 0..kk {
                    dest[d] = PATTERNS[p];
                    p += 1;
                    d += 1;
                }
                n -= kk;
            } else if n < 2 || 3 * n < kk {
                // Finish with random.
                randpasses += n;
                break;
            } else {
                // Pad out with n of the k available.
                loop {
                    let kc = k as usize;
                    if n == kc || s.choose(kc as u64)? < n as u64 {
                        dest[d] = PATTERNS[p];
                        d += 1;
                        n -= 1;
                    }
                    p += 1;
                    k -= 1;
                    if n == 0 {
                        break;
                    }
                }
                break;
            }
        }
    }
    let mut top = num - randpasses; // top of initialized data

    // Stage 2: Bresenham DDA shuffle; random passes evenly spaced.
    let randpasses = randpasses.wrapping_sub(1);
    let mut accum: usize = randpasses;
    for nn in 0..num {
        if accum <= randpasses {
            accum = accum.wrapping_add(num - 1);
            dest[top] = dest[nn];
            top += 1;
            dest[nn] = -1;
        } else {
            let swap = nn + s.choose((top - nn) as u64)? as usize;
            dest.swap(nn, swap);
        }
        accum = accum.wrapping_sub(randpasses);
    }
    debug_assert_eq!(top, num);
    Ok(())
}

// ---------------------------------------------------------------------------
// dopass support: fillpattern, dosync, dorewind
// ---------------------------------------------------------------------------

const SECTOR_SIZE: u64 = 512;
const SECTOR_MASK: u64 = SECTOR_SIZE - 1;
const PERIODIC_OUTPUT_SIZE: usize = 60 * 1024;
const NONPERIODIC_OUTPUT_SIZE: usize = 64 * 1024;
const VERBOSE_UPDATE_SECS: u64 = 5;
const PASS_NAME_SIZE: usize = 7;

/// `periodic_pattern(type)`.
fn periodic_pattern(ty: i32) -> bool {
    if ty <= 0 {
        return false;
    }
    let bits = (ty as u32) & 0xfff;
    let bits = bits | (bits << 12);
    let r0 = ((bits >> 4) & 255) as u8;
    let r1 = ((bits >> 8) & 255) as u8;
    let r2 = (bits & 255) as u8;
    r0 != r1 || r0 != r2
}

/// `fillpattern(type, r, size)` — r must have room for at least 3
/// bytes plus `size` fill bytes (the C buffer is FILLPATTERN_SIZE).
fn fillpattern(ty: i32, r: &mut [u8], size: usize) {
    let mut bits = (ty as u32) & 0xfff;
    bits |= bits << 12;
    r[0] = ((bits >> 4) & 255) as u8;
    r[1] = ((bits >> 8) & 255) as u8;
    r[2] = (bits & 255) as u8;
    let mut i = 3usize;
    while i <= size / 2 {
        let (a, b) = r.split_at_mut(i);
        b[..i].copy_from_slice(&a[..i]);
        i *= 2;
    }
    if i < size {
        let (a, b) = r.split_at_mut(i);
        b[..size - i].copy_from_slice(&a[..size - i]);
    }

    // Invert the first bit of every sector.
    if ty & 0x1000 != 0 {
        let mut i = 0usize;
        while i < size {
            r[i] ^= 0x80;
            i += SECTOR_SIZE as usize;
        }
    }
}

/// `passname(data, name)` — "random" or 6 hex digits.
fn passname(data: Option<&[u8]>, name: &mut [u8; PASS_NAME_SIZE]) {
    match data {
        Some(d) => {
            name[0] = b"0123456789abcdef"[(d[0] >> 4) as usize];
            name[1] = b"0123456789abcdef"[(d[0] & 15) as usize];
            name[2] = b"0123456789abcdef"[(d[1] >> 4) as usize];
            name[3] = b"0123456789abcdef"[(d[1] & 15) as usize];
            name[4] = b"0123456789abcdef"[(d[2] >> 4) as usize];
            name[5] = b"0123456789abcdef"[(d[2] & 15) as usize];
            name[6] = 0;
        }
        None => {
            name[..7].copy_from_slice(b"random\0");
        }
    }
}

/// ignorable_sync_errno — EINVAL, EBADF, EISDIR.
fn ignorable_sync_errno(e: rustix::io::Errno) -> bool {
    matches!(
        e,
        rustix::io::Errno::INVAL | rustix::io::Errno::BADF | rustix::io::Errno::ISDIR
    )
}

/// `dosync(fd, qname)` — fdatasync, then fsync, then sync().
fn dosync<Fd: std::os::fd::AsFd>(fd: &Fd, qname: &[u8]) -> Result<(), SyncFail> {
    match rustix::fs::fdatasync(fd) {
        Ok(()) => return Ok(()),
        Err(e) if !ignorable_sync_errno(e) => {
            let mut m = diag_head();
            m.extend_from_slice(qname);
            m.extend_from_slice(b": fdatasync failed: ");
            m.extend_from_slice(&errno_text(rx_err(e)));
            m.push(b'\n');
            stderr_write(&m);
            return Err(SyncFail::Other(e));
        }
        _ => {}
    }
    match rustix::fs::fsync(fd) {
        Ok(()) => return Ok(()),
        Err(e) if !ignorable_sync_errno(e) => {
            let mut m = diag_head();
            m.extend_from_slice(qname);
            m.extend_from_slice(b": fsync failed: ");
            m.extend_from_slice(&errno_text(rx_err(e)));
            m.push(b'\n');
            stderr_write(&m);
            return Err(SyncFail::Other(e));
        }
        _ => {}
    }
    // sync() — best effort; cannot fail observably here.
    rustix::fs::sync();
    Ok(())
}

#[derive(Debug)]
pub enum SyncFail {
    /// dosync reported an error (errno preserved for EIO check).
    Other(rustix::io::Errno),
}

// ---------------------------------------------------------------------------
// diagnostics helpers
// ---------------------------------------------------------------------------

static PROG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// set_program_name: gnulib error() prints program_invocation_name,
/// i.e. argv[0] verbatim (no basename stripping).
pub fn set_prog(name: &[u8]) {
    let _ = PROG.set(name.to_vec());
}

fn prog() -> &'static [u8] {
    PROG.get().map(|v| v.as_slice()).unwrap_or(b"shred")
}

fn diag_head() -> Vec<u8> {
    let mut m = prog().to_vec();
    m.extend_from_slice(b": ");
    m
}

fn stderr_write(b: &[u8]) {
    let _ = io::stderr().write_all(b);
}

fn errno_text(errno: i32) -> Vec<u8> {
    let e = io::Error::from_raw_os_error(errno);
    let s = e.to_string();
    match s.rfind(" (os error") {
        Some(i) => s.as_bytes()[..i].to_vec(),
        None => s.into_bytes(),
    }
}

/// error(0, errno, "%s: <msg>", qname) style diagnostic.
fn diag_named(qname: &[u8], msg: &[u8], errno: Option<i32>) {
    let mut m = diag_head();
    m.extend_from_slice(qname);
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    if let Some(e) = errno {
        m.extend_from_slice(b": ");
        m.extend_from_slice(&errno_text(e));
    }
    m.push(b'\n');
    stderr_write(&m);
}

fn diag_plain(msg: &[u8]) {
    let mut m = diag_head();
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
}

// ---------------------------------------------------------------------------
// shred engine (dopass / do_wipefd / wipefd / wipename / wipefile)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RemoveMethod {
    None = 0,
    Unlink = 1,
    Wipe = 2,
    Wipesync = 3,
}

pub struct Options {
    pub force: bool,
    pub n_iterations: u64,
    /// -s size; -1 = unknown.
    pub size: i64,
    pub remove_file: RemoveMethod,
    pub verbose: bool,
    pub exact: bool,
    pub zero_fill: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            force: false,
            n_iterations: 3,
            size: -1,
            remove_file: RemoveMethod::None,
            verbose: false,
            exact: false,
            zero_fill: false,
        }
    }
}

use rustix::io::Errno as RxErrno;

fn rx_err(e: rustix::io::Errno) -> i32 {
    e.raw_os_error()
}

fn st_blksize(st: &rustix::fs::Stat) -> u64 {
    // ST_BLKSIZE: st_blksize if sane, else DEV_BSIZE (4096).
    let bs = st.st_blksize;
    if bs > 0 && (bs as u64) <= (u64::MAX) / 8 + 1 {
        bs as u64
    } else {
        4096
    }
}

fn file_type(st: &rustix::fs::Stat) -> rustix::fs::FileType {
    rustix::fs::FileType::from_raw_mode(st.st_mode)
}

/// `dorewind(fd, st)` — lseek(fd, 0, SEEK_SET).
fn dorewind<Fd: std::os::fd::AsFd>(fd: &Fd) -> Result<(), i32> {
    match rustix::fs::seek(fd, rustix::fs::SeekFrom::Start(0)) {
        Ok(0) => Ok(()),
        Ok(_) => Err(rustix::io::Errno::INVAL.raw_os_error()),
        Err(e) => Err(rx_err(e)),
    }
}

// `direct_mode` is a no-op: we never enable O_DIRECT, which is
// observably equivalent (the kernel falls back to buffered I/O and
// GNU retries EINVAL identically).

/// Result of one dopass: Ok(true) = write_error only, Ok(false) = clean,
/// Err(()) = other_error (diagnostic already printed).
enum PassResult {
    Clean,
    WriteError,
    OtherError,
}

/// `dopass(fd, st, qname, sizep, type, rs, k, n)`.
/// sizep is the remaining size; -1 means unknown.
#[allow(clippy::too_many_arguments)]
fn dopass<Fd: std::os::fd::AsFd>(
    fd: &Fd,
    _st: &rustix::fs::Stat,
    qname: &[u8],
    sizep: &mut i64,
    ty: i32,
    rs: &mut RandRead,
    k: u64,
    n: u64,
) -> Result<PassResult, RandErr> {
    let mut size = *sizep;
    let output_size = if periodic_pattern(ty) {
        PERIODIC_OUTPUT_SIZE
    } else {
        NONPERIODIC_OUTPUT_SIZE
    };
    let fill_size = output_size.div_ceil(3) * 3;
    let mut pbuf = vec![0u8; fill_size];

    let mut pass_string = [0u8; PASS_NAME_SIZE];
    let mut write_error = false;
    let other_error = false;

    // GNU enables O_DIRECT for large files; never enabling it is
    // observably equivalent (buffered I/O, same bytes on disk).

    match dorewind(fd) {
        Ok(()) => {}
        Err(e) => {
            diag_named(qname, b"cannot rewind", Some(e));
            return Ok(PassResult::OtherError);
        }
    }

    // Constant fill patterns need only be set up once.
    if ty >= 0 {
        let lim = if size >= 0 && (size as usize) < fill_size {
            size as usize
        } else {
            fill_size
        };
        fillpattern(ty, &mut pbuf, lim);
        passname(Some(&pbuf[..3]), &mut pass_string);
    } else {
        passname(None, &mut pass_string);
    }

    let mut thresh: Option<u64> = None;
    let mut previous_human_offset: Vec<u8> = Vec::new();

    if n != 0 {
        let mut m = diag_head();
        m.extend_from_slice(qname);
        m.extend_from_slice(b": pass ");
        m.extend_from_slice(k.to_string().as_bytes());
        m.extend_from_slice(b"/");
        m.extend_from_slice(n.to_string().as_bytes());
        m.extend_from_slice(b" (");
        m.extend_from_slice(&pass_string[..6]);
        m.extend_from_slice(b")...");
        m.push(b'\n');
        stderr_write(&m);
        thresh = Some(now_secs() + VERBOSE_UPDATE_SECS);
    }

    let mut offset: i64 = 0;
    'outer: loop {
        // How much to write this time?
        let mut lim = output_size;
        if size >= 0 && size - offset < output_size as i64 {
            if size < offset {
                break;
            }
            lim = (size - offset) as usize;
            if lim == 0 {
                break;
            }
        }
        if ty < 0 {
            rs.randread(&mut pbuf[..lim])?;
        }
        // Loop to retry partial writes.
        let mut soff = 0usize;
        let mut eof_found = false;
        while soff < lim {
            match rustix::io::write(fd, &pbuf[soff..lim]) {
                Ok(0) => {
                    // write() returned 0.
                    if size < 0 {
                        if (offset as u64) + (soff as u64) <= i64::MAX as u64 {
                            *sizep = offset + soff as i64;
                            size = *sizep;
                        }
                        eof_found = true;
                        break;
                    } else {
                        let mut m = diag_head();
                        m.extend_from_slice(qname);
                        m.extend_from_slice(b": error writing at offset ");
                        m.extend_from_slice((offset + soff as i64).to_string().as_bytes());
                        m.extend_from_slice(b": ");
                        m.extend_from_slice(&errno_text(0));
                        m.push(b'\n');
                        stderr_write(&m);
                        return Ok(PassResult::OtherError);
                    }
                }
                Ok(nw) => {
                    soff += nw;
                }
                Err(e) => {
                    let errno = rx_err(e);
                    if size < 0 && errno == rustix::io::Errno::NOSPC.raw_os_error() {
                        // We have found the end of the file.
                        if (offset as u64) + (soff as u64) <= i64::MAX as u64 {
                            *sizep = offset + soff as i64;
                            size = *sizep;
                        }
                        eof_found = true;
                        break;
                    } else {
                        let mut m = diag_head();
                        m.extend_from_slice(qname);
                        m.extend_from_slice(b": error writing at offset ");
                        m.extend_from_slice((offset + soff as i64).to_string().as_bytes());
                        m.extend_from_slice(b": ");
                        m.extend_from_slice(&errno_text(errno));
                        m.push(b'\n');
                        stderr_write(&m);

                        // 'shred' is often used on bad media, before
                        // throwing it out. Don't give up on bad blocks:
                        // lim is always a multiple of SECTOR_SIZE except
                        // at the end.
                        if errno == rustix::io::Errno::IO.raw_os_error()
                            && size >= 0
                            && (soff as u64 | SECTOR_MASK) < lim as u64
                        {
                            let soff1 = ((soff as u64) | SECTOR_MASK) + 1;
                            match rustix::fs::seek(
                                fd,
                                rustix::fs::SeekFrom::Start((offset + soff1 as i64) as u64),
                            ) {
                                Ok(_) => {
                                    // Arrange to skip this block.
                                    write_error = true;
                                    soff = soff1 as usize;
                                    continue;
                                }
                                Err(le) => {
                                    diag_named(qname, b"lseek failed", Some(rx_err(le)));
                                }
                            }
                        }
                        return Ok(PassResult::OtherError);
                    }
                }
            }
        }
        let _ = eof_found;

        if i64::MAX - offset < soff as i64 {
            diag_named(qname, b"file too large", None);
            return Ok(PassResult::OtherError);
        }

        offset += soff as i64;

        let done = offset == size;

        // Time to print progress?
        if n != 0 {
            let now = now_secs();
            let fire =
                (done && !previous_human_offset.is_empty()) || thresh.is_some_and(|t| t <= now);
            if fire {
                let human_progress_opts = HUMAN_AUTOSCALE | HUMAN_SI | HUMAN_BASE_1024 | HUMAN_B;
                let human_offset = human_readable(
                    offset.max(0) as u128,
                    HUMAN_FLOOR | human_progress_opts,
                    1,
                    1,
                );

                if done || previous_human_offset != human_offset.as_bytes() {
                    if size < 0 {
                        let mut m = diag_head();
                        m.extend_from_slice(qname);
                        m.extend_from_slice(b": pass ");
                        m.extend_from_slice(k.to_string().as_bytes());
                        m.extend_from_slice(b"/");
                        m.extend_from_slice(n.to_string().as_bytes());
                        m.extend_from_slice(b" (");
                        m.extend_from_slice(&pass_string[..6]);
                        m.extend_from_slice(b")...");
                        m.extend_from_slice(human_offset.as_bytes());
                        m.push(b'\n');
                        stderr_write(&m);
                    } else {
                        let off = offset as u64;
                        let sz = size as u64;
                        let percent = if sz == 0 {
                            100
                        } else if off <= u64::MAX / 100 {
                            (off * 100 / sz) as i32
                        } else {
                            (off / (sz / 100)) as i32
                        };
                        let human_size =
                            human_readable(size as u128, HUMAN_CEILING | human_progress_opts, 1, 1);
                        let shown_offset: &str = if done {
                            human_size.as_str()
                        } else {
                            human_offset.as_str()
                        };
                        let mut m = diag_head();
                        m.extend_from_slice(qname);
                        m.extend_from_slice(b": pass ");
                        m.extend_from_slice(k.to_string().as_bytes());
                        m.extend_from_slice(b"/");
                        m.extend_from_slice(n.to_string().as_bytes());
                        m.extend_from_slice(b" (");
                        m.extend_from_slice(&pass_string[..6]);
                        m.extend_from_slice(b")...");
                        m.extend_from_slice(shown_offset.as_bytes());
                        m.extend_from_slice(b"/");
                        m.extend_from_slice(human_size.as_bytes());
                        m.extend_from_slice(b" ");
                        m.extend_from_slice(percent.to_string().as_bytes());
                        m.extend_from_slice(b"%");
                        m.push(b'\n');
                        stderr_write(&m);
                    }

                    previous_human_offset = human_offset.into_bytes();
                    thresh = Some(now + VERBOSE_UPDATE_SECS);

                    // Periodic syncs keep displayed progress accurate.
                    match dosync(fd, qname) {
                        Ok(()) => {}
                        Err(SyncFail::Other(e)) => {
                            if e != RxErrno::IO {
                                return Ok(PassResult::OtherError);
                            }
                            write_error = true;
                        }
                    }
                }
            }
        }
        continue 'outer;
    }

    // Force what we just wrote to hit the media.
    match dosync(fd, qname) {
        Ok(()) => {}
        Err(SyncFail::Other(e)) => {
            if e != RxErrno::IO {
                return Ok(PassResult::OtherError);
            }
            write_error = true;
        }
    }

    if other_error {
        Ok(PassResult::OtherError)
    } else if write_error {
        Ok(PassResult::WriteError)
    } else {
        Ok(PassResult::Clean)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `do_wipefd(fd, qname, s, flags)`.
fn do_wipefd<Fd: std::os::fd::AsFd>(
    fd: &Fd,
    qname: &[u8],
    rs: &mut RandIntSource,
    flags: &Options,
) -> Result<bool, RandErr> {
    let st = match rustix::fs::fstat(fd) {
        Ok(s) => s,
        Err(e) => {
            diag_named(qname, b"fstat failed", Some(rx_err(e)));
            return Ok(false);
        }
    };
    let ft = file_type(&st);

    // If we know that we can't possibly shred the file, give up now.
    if (ft == rustix::fs::FileType::CharacterDevice && rustix::termios::isatty(fd))
        || ft == rustix::fs::FileType::Fifo
        || ft == rustix::fs::FileType::Socket
    {
        diag_named(qname, b"invalid file type", None);
        return Ok(false);
    } else if ft == rustix::fs::FileType::RegularFile && st.st_size < 0 {
        diag_named(qname, b"file has negative size", None);
        return Ok(false);
    }

    // Allocate pass array.
    let n_iter = flags.n_iterations as usize;
    let mut passarray = vec![0i32; 0];
    if n_iter > 0 && std::mem::size_of::<i32>() > 0 {
        // try_reserve to catch absurd -n values like xnmalloc does.
        let mut v: Vec<i32> = Vec::new();
        if v.try_reserve_exact(n_iter).is_err() {
            diag_plain(b"memory exhausted");
            std::process::exit(1);
        }
        v.resize(n_iter, 0);
        passarray = v;
    }

    let mut size: i64 = flags.size;
    let mut i_size: i64 = 0;
    if size == -1 {
        if ft == rustix::fs::FileType::RegularFile {
            size = st.st_size;
            if !flags.exact {
                // Round up to the nearest block size to clear slack space.
                let blksize = st_blksize(&st) as i64;
                let remainder = size % blksize;
                if size != 0 && size < blksize {
                    i_size = size;
                }
                if remainder != 0 {
                    let size_incr = blksize - remainder;
                    size = size.saturating_add(size_incr.min(i64::MAX - size));
                }
            }
        } else {
            // lseek END: positive => device size; else unknown.
            size = match rustix::fs::seek(fd, rustix::fs::SeekFrom::End(0)) {
                Ok(n) => n as i64,
                Err(_) => -1,
            };
            if size <= 0 {
                size = -1;
            }
        }
    } else if ft == rustix::fs::FileType::RegularFile
        && st.st_size < std::cmp::min(st_blksize(&st) as i64, size)
    {
        i_size = st.st_size;
    }

    // Schedule the passes in random order.
    genpattern(&mut passarray, n_iter, rs)?;

    let mut ok = true;
    let total_passes = flags.n_iterations + u64::from(flags.zero_fill);
    let n_print: u64 = if flags.verbose { total_passes } else { 0 };

    loop {
        let mut pass_size;
        let mut pn = n_print;
        if i_size != 0 {
            pass_size = i_size;
            i_size = 0;
            pn = 0;
        } else if size != 0 {
            pass_size = size;
            size = 0;
        } else {
            break;
        }

        for i in 0..total_passes {
            let ty = if i < flags.n_iterations {
                passarray[i as usize]
            } else {
                0
            };

            match dopass(fd, &st, qname, &mut pass_size, ty, rs_source(rs), i + 1, pn)? {
                PassResult::Clean => {}
                PassResult::WriteError => ok = false,
                PassResult::OtherError => {
                    ok = false;
                    return Ok(ok);
                }
            }
        }
        let _ = &mut pass_size;
    }

    // Now deallocate the data.
    if flags.remove_file != RemoveMethod::None && ft == rustix::fs::FileType::RegularFile {
        if let Err(e) = rustix::fs::ftruncate(fd, 0) {
            diag_named(qname, b"error truncating", Some(rx_err(e)));
            ok = false;
            return Ok(ok);
        }
    }

    Ok(ok)
}

fn rs_source(rs: &mut RandIntSource) -> &mut RandRead {
    rs.source_mut()
}

/// `wipefd(fd, qname, s, flags)` — fcntl O_APPEND check then do_wipefd.
pub fn wipefd<Fd: std::os::fd::AsFd>(
    fd: &Fd,
    qname: &[u8],
    rs: &mut RandIntSource,
    flags: &Options,
) -> Result<bool, RandErr> {
    let fd_flags = match rustix::fs::fcntl_getfl(fd) {
        Ok(f) => f,
        Err(e) => {
            diag_named(qname, b"fcntl failed", Some(rx_err(e)));
            return Ok(false);
        }
    };
    if fd_flags.contains(rustix::fs::OFlags::APPEND) {
        diag_named(qname, b"cannot shred append-only file descriptor", None);
        return Ok(false);
    }
    do_wipefd(fd, qname, rs, flags)
}

// ---------------------------------------------------------------------------
// xstrtol / xdectoint (lib/xstrtol.c, lib/xdectoint.c)
// ---------------------------------------------------------------------------

const STROLOL_OVERFLOW: u8 = 1;
const STROLOL_INVALID_SUFFIX: u8 = 2;
const STROLOL_INVALID: u8 = 4;

fn is_space_c(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// strtoumax: returns (value, endptr_offset, range_error).
/// endptr_offset is 0 when no conversion was performed.
fn strtoumax_base(s: &[u8], base: u32) -> (u64, usize, bool) {
    let mut i = 0usize;
    while i < s.len() && is_space_c(s[i]) {
        i += 1;
    }
    if i < s.len() && s[i] == b'+' {
        i += 1;
    }

    let mut val: u64 = 0;
    let mut overflow = false;
    let mut any = false;

    macro_rules! push {
        ($d:expr, $radix:expr) => {{
            any = true;
            match val
                .checked_mul($radix)
                .and_then(|x| x.checked_add($d as u64))
            {
                Some(x) => val = x,
                None => {
                    val = u64::MAX;
                    overflow = true;
                }
            }
        }};
    }

    if base == 0 {
        if i + 2 < s.len()
            && s[i] == b'0'
            && (s[i + 1] == b'x' || s[i + 1] == b'X')
            && s[i + 2].is_ascii_hexdigit()
        {
            i += 2;
            while i < s.len() && s[i].is_ascii_hexdigit() {
                let d = (s[i] as char).to_digit(16).unwrap();
                push!(d, 16);
                i += 1;
            }
        } else if i < s.len() && s[i] == b'0' {
            i += 1;
            any = true;
            while i < s.len() && (b'0'..=b'7').contains(&s[i]) {
                push!((s[i] - b'0') as u32, 8);
                i += 1;
            }
        } else {
            while i < s.len() && s[i].is_ascii_digit() {
                push!((s[i] - b'0') as u32, 10);
                i += 1;
            }
        }
    } else {
        while i < s.len() {
            let d = match (s[i] as char).to_digit(base) {
                Some(d) => d,
                None => break,
            };
            push!(d, base as u64);
            i += 1;
        }
    }

    if !any {
        return (0, 0, false);
    }
    (val, i, overflow)
}

fn bkm_scale(x: &mut u64, factor: u64) -> bool {
    match x.checked_mul(factor) {
        Some(v) => {
            *x = v;
            false
        }
        None => {
            *x = u64::MAX;
            true
        }
    }
}

/// `__xstrtol(s, NULL, base, &val, valid_suffixes)` for unsigned u64.
/// Returns (err_flags, value); err_flags uses STROLOL_* bits.
fn xstrtoumax(s: &[u8], base: u32, valid_suffixes: &[u8]) -> (u8, u64) {
    // Unsigned types reject a leading '-' (after whitespace).
    let mut q = 0usize;
    while q < s.len() && is_space_c(s[q]) {
        q += 1;
    }
    if q < s.len() && s[q] == b'-' {
        return (STROLOL_INVALID, 0);
    }

    let (mut tmp, consumed, range_err) = strtoumax_base(s, base);
    let mut err = if range_err { STROLOL_OVERFLOW } else { 0 };
    let mut p = consumed;

    if p == 0 {
        // No number; a valid suffix means the number is 1.
        if !valid_suffixes.is_empty() && p < s.len() && valid_suffixes.contains(&s[p]) {
            tmp = 1;
        } else {
            return (STROLOL_INVALID, tmp);
        }
    }

    if p < s.len() {
        let mut base_mul: u64 = 1024;
        let mut suffixes = 1usize;
        let c = s[p];

        if !valid_suffixes.contains(&c) {
            return (err | STROLOL_INVALID_SUFFIX, tmp);
        }

        // Optional second suffix char for the multiplier family.
        if matches!(
            c,
            b'E' | b'G'
                | b'g'
                | b'k'
                | b'K'
                | b'M'
                | b'm'
                | b'P'
                | b'Q'
                | b'R'
                | b'T'
                | b't'
                | b'Y'
                | b'Z'
        ) && valid_suffixes.contains(&b'0')
        {
            if p + 2 < s.len() && s[p + 1] == b'i' && s[p + 2] == b'B' {
                suffixes += 2;
            } else if p + 1 < s.len() && (s[p + 1] == b'B' || s[p + 1] == b'D') {
                base_mul = 1000;
                suffixes += 1;
            }
        }

        let mut overflow = false;
        match c {
            b'b' => overflow = bkm_scale(&mut tmp, 512),
            b'B' => overflow = bkm_scale(&mut tmp, 1024),
            b'c' => {}
            b'E' => {
                for _ in 0..6 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'G' | b'g' => {
                for _ in 0..3 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'k' | b'K' => overflow = bkm_scale(&mut tmp, base_mul),
            b'M' | b'm' => {
                overflow |= bkm_scale(&mut tmp, base_mul);
                overflow |= bkm_scale(&mut tmp, base_mul);
            }
            b'P' => {
                for _ in 0..5 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'Q' => {
                for _ in 0..10 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'R' => {
                for _ in 0..9 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'T' | b't' => {
                for _ in 0..4 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'w' => overflow = bkm_scale(&mut tmp, 2),
            b'Y' => {
                for _ in 0..8 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            b'Z' => {
                for _ in 0..7 {
                    overflow |= bkm_scale(&mut tmp, base_mul);
                }
            }
            _ => {
                return (err | STROLOL_INVALID_SUFFIX, tmp);
            }
        }

        if overflow {
            err |= STROLOL_OVERFLOW;
        }
        p += suffixes;
        if p < s.len() {
            err |= STROLOL_INVALID_SUFFIX;
        }
    }

    (err, tmp)
}

/// xdectoint failure diagnostic (without the "prog: " prefix).
pub struct NumFail {
    pub msg: Vec<u8>,
    pub errno: Option<i32>,
}

/// `xnumtoint` — parse or return the fatal diagnostic info.
pub fn xnumtoint(
    n_str: &[u8],
    base: u32,
    min: u64,
    max: u64,
    suffixes: &[u8],
    err: &[u8],
) -> Result<u64, NumFail> {
    let (mut s_err, tnum) = xstrtoumax(n_str, base, suffixes);
    let mut errno: i32 = 0;

    if s_err == 0 {
        if tnum < min || tnum > max {
            s_err = STROLOL_OVERFLOW;
            // Use the INT range as a heuristic to distinguish type
            // overflow rather than other min/max limits.
            if tnum > i32::MAX as u64 / 2 {
                errno = rustix::io::Errno::OVERFLOW.raw_os_error();
            } else {
                errno = rustix::io::Errno::RANGE.raw_os_error();
            }
        }
    } else if s_err == STROLOL_OVERFLOW {
        errno = rustix::io::Errno::OVERFLOW.raw_os_error();
    } else if s_err == STROLOL_INVALID_SUFFIX | STROLOL_OVERFLOW {
        errno = 0; // Don't show ERANGE errors for invalid numbers.
    }

    if s_err != 0 {
        let errno = if errno == 0 { None } else { Some(errno) };
        let mut msg = err.to_vec();
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&quote_locale(n_str));
        return Err(NumFail { msg, errno });
    }
    Ok(tnum)
}

/// xdectoumax: base-10 with empty suffix set.
pub fn xdectoumax(n_str: &[u8], min: u64, max: u64, err: &[u8]) -> Result<u64, NumFail> {
    xnumtoint(n_str, 10, min, max, b"", err)
}

/// xnumtoumax: caller-chosen base and suffix set.
pub fn xnumtoumax(
    n_str: &[u8],
    base: u32,
    min: u64,
    max: u64,
    suffixes: &[u8],
    err: &[u8],
) -> Result<u64, NumFail> {
    xnumtoint(n_str, base, min, max, suffixes, err)
}

// ---------------------------------------------------------------------------
// name wiping (wipename / incname in shred.c; gnulib filename helpers)
// ---------------------------------------------------------------------------

/// Characters allowed in a file name — a safe universal set (base 64).
const NAMESET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.";

/// `last_component(name)` — byte offset of the last path component.
/// gnulib semantics: skip leading slashes; base = first char after the
/// last slash-run that is followed by a non-slash... precisely, the
/// position after the last '/' that precedes a non-'/' char.
fn last_component_off(name: &[u8]) -> usize {
    let mut base = 0usize;
    while base < name.len() && name[base] == b'/' {
        base += 1;
    }
    let mut p = base;
    let mut last_was_slash = false;
    while p < name.len() {
        if name[p] == b'/' {
            last_was_slash = true;
        } else if last_was_slash {
            base = p;
            last_was_slash = false;
        }
        p += 1;
    }
    base
}

/// `base_len(name)` — strlen minus trailing slashes (min 1 semantics:
/// gnulib keeps at least... actually returns len after stripping '/').
fn base_len(name: &[u8]) -> usize {
    let mut len = name.len();
    while len > 1 && name[len - 1] == b'/' {
        len -= 1;
    }
    len
}

/// `dir_name(file)` — leading-directories part, "." when none.
fn dir_name_bytes(file: &[u8]) -> Vec<u8> {
    // dir_len: prefix_length is 1 when file starts with '/'.
    let prefix_length = if !file.is_empty() && file[0] == b'/' {
        1
    } else {
        0
    };
    let lc = last_component_off(file);
    let mut length = lc;
    while prefix_length < length && file[length - 1] == b'/' {
        length -= 1;
    }
    if length == 0 {
        b".".to_vec()
    } else {
        file[..length].to_vec()
    }
}

/// `incname(name, len)` — increment big-endian base-NAMESET number.
/// Returns false when already at the greatest value.
fn incname(name: &mut [u8], len: usize) -> bool {
    let mut i = len;
    while i > 0 {
        i -= 1;
        let c = name[i];
        // strchr(nameset, c) — c is always in nameset here.
        let pos = NAMESET.iter().position(|&x| x == c).unwrap_or(0);
        if pos + 1 < NAMESET.len() {
            name[i] = NAMESET[pos + 1];
            return true;
        }
        name[i] = NAMESET[0];
    }
    false
}

/// `wipename(oldname, qoldname, flags)`.
/// oldname is the (mutable) path bytes; qoldname its quotef form.
fn wipename(oldname: &mut Vec<u8>, qoldname: &[u8], flags: &Options) -> Result<bool, RandErr> {
    let mut newname = oldname.clone();
    let base_off = last_component_off(&newname);
    let dir = dir_name_bytes(&newname);
    let qdir = quotef(&dir);
    let mut first = true;
    let mut ok = true;
    let mut dir_fd: Option<std::fs::File> = None;

    if flags.remove_file == RemoveMethod::Wipesync {
        // open(dir, O_RDONLY|O_DIRECTORY|O_NOCTTY|O_NONBLOCK)
        dir_fd = open_dir(&dir);
    }

    if flags.verbose {
        let mut m = diag_head();
        m.extend_from_slice(qoldname);
        m.extend_from_slice(b": removing");
        m.push(b'\n');
        stderr_write(&m);
    }

    if flags.remove_file != RemoveMethod::Unlink {
        let mut len = base_len(&newname[base_off..]);
        while len != 0 {
            for i in 0..len {
                newname[base_off + i] = NAMESET[0];
            }
            let mut rename_ok = false;
            loop {
                // Build newname cstring = dir part + len obfuscated chars.
                let new_c: Vec<u8> = { newname[..base_off + len].to_vec() };
                match rename_noreplace(oldname, &new_c) {
                    Ok(()) => {
                        rename_ok = true;
                        break;
                    }
                    Err(e) if e.raw_os_error() == rustix::io::Errno::EXIST.raw_os_error() => {
                        // try next name
                        let mut base_slice = newname[base_off..base_off + len].to_vec();
                        let inc = incname(&mut base_slice, len);
                        // write back (may have rolled over)
                        newname[base_off..base_off + len].copy_from_slice(&base_slice);
                        if !inc {
                            break;
                        }
                        continue;
                    }
                    Err(_) => break,
                }
            }
            if rename_ok {
                if let Some(fd) = &dir_fd {
                    if dosync(fd, &qdir).is_err() {
                        ok = false;
                    }
                }
                if flags.verbose {
                    let mut m = diag_head();
                    let old: &[u8] = if first { qoldname } else { oldname };
                    m.extend_from_slice(old);
                    m.extend_from_slice(b": renamed to ");
                    // newname cstring for display = bytes up to NUL at base_off+len
                    m.extend_from_slice(&newname[..base_off + len]);
                    m.push(b'\n');
                    stderr_write(&m);
                    first = false;
                }
                // memcpy(oldname + (base - newname), base, len + 1)
                let newbase: Vec<u8> = newname[base_off..base_off + len].to_vec();
                oldname.truncate(base_off);
                oldname.extend_from_slice(&newbase);
            }
            len -= 1;
        }
    }

    // unlink(oldname)
    match unlink_path(oldname) {
        Ok(()) => {
            if flags.verbose {
                let mut m = diag_head();
                m.extend_from_slice(qoldname);
                m.extend_from_slice(b": removed");
                m.push(b'\n');
                stderr_write(&m);
            }
        }
        Err(e) => {
            diag_named(qoldname, b"failed to remove", Some(e));
            ok = false;
        }
    }
    if let Some(fd) = dir_fd {
        if dosync(&fd, &qdir).is_err() {
            ok = false;
        }
        // close(fd): errors essentially unobservable; drop is fine.
        drop(fd);
    }
    Ok(ok)
}

fn open_dir(dir: &[u8]) -> Option<std::fs::File> {
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(dir));
    rustix::fs::openat(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOCTTY
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .ok()
    .map(std::fs::File::from)
}

fn rename_noreplace(old: &[u8], new: &[u8]) -> Result<(), rustix::io::Errno> {
    let op = std::path::Path::new(std::ffi::OsStr::from_bytes(old));
    let np = std::path::Path::new(std::ffi::OsStr::from_bytes(new));
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        op,
        rustix::fs::CWD,
        np,
        rustix::fs::RenameFlags::NOREPLACE,
    )
}

fn unlink_path(name: &[u8]) -> Result<(), i32> {
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(name));
    rustix::fs::unlink(path).map_err(rx_err)
}

/// `wipefile(name, qname, s, flags)`.
pub fn wipefile(
    name: &[u8],
    qname: &[u8],
    rs: &mut RandIntSource,
    flags: &Options,
) -> Result<bool, RandErr> {
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(name));
    let oflags = rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NOCTTY;
    let fd = match rustix::fs::openat(rustix::fs::CWD, path, oflags, rustix::fs::Mode::empty()) {
        Ok(f) => f,
        Err(e) => {
            // GNU: retry only on EACCES with --force, and only when the
            // chmod succeeds; a failed chmod leaves its own errno, which
            // is what the diagnostic reports (see shred.c FIXME note).
            if e == rustix::io::Errno::ACCESS && flags.force {
                match rustix::fs::chmod(path, rustix::fs::Mode::from_bits_truncate(0o200)) {
                    Ok(()) => {
                        match rustix::fs::openat(
                            rustix::fs::CWD,
                            path,
                            oflags,
                            rustix::fs::Mode::empty(),
                        ) {
                            Ok(f) => f,
                            Err(e2) => {
                                diag_named(qname, b"failed to open for writing", Some(rx_err(e2)));
                                return Ok(false);
                            }
                        }
                    }
                    Err(ce) => {
                        diag_named(qname, b"failed to open for writing", Some(rx_err(ce)));
                        return Ok(false);
                    }
                }
            } else {
                diag_named(qname, b"failed to open for writing", Some(rx_err(e)));
                return Ok(false);
            }
        }
    };

    let f = std::fs::File::from(fd);
    let mut ok = do_wipefd(&f, qname, rs, flags)?;
    drop(f);
    // close(fd) errors are not observable through std::fs::File.

    if ok && flags.remove_file != RemoveMethod::None {
        let mut name_vec = name.to_vec();
        ok = wipename(&mut name_vec, qname, flags)?;
    }
    Ok(ok)
}

impl RandIntSource {
    /// Access the underlying randread source for dopass.
    pub fn source_mut(&mut self) -> &mut RandRead {
        &mut self.source
    }
}

/// `shred -` : shred standard output (fd 1).
pub fn wipe_stdout(qname: &[u8], rs: &mut RandIntSource, flags: &Options) -> Result<bool, RandErr> {
    let stdout = std::io::stdout();
    wipefd(&stdout, qname, rs, flags)
}

/// Whether LC_MESSAGES resolves to an English locale. GNU suppresses
/// the --help "Report any translation bugs" line for en_* locales only.
/// Uses `locale` so invalid locale names fall back to "C" exactly like
/// setlocale(LC_ALL, "").
pub fn lc_messages_is_en() -> bool {
    use std::sync::OnceLock;
    static EN: OnceLock<bool> = OnceLock::new();
    *EN.get_or_init(|| {
        let Ok(out) = std::process::Command::new("locale")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let s = String::from_utf8_lossy(&out.stdout);
        s.lines().any(|l| {
            l.strip_prefix("LC_MESSAGES=")
                .map(|v| v.trim().trim_matches('"').starts_with("en_"))
                .unwrap_or(false)
        })
    })
}
