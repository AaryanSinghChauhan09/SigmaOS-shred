//! shred — overwrite file contents before deletion (or in place).
#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEED: AtomicU64 = AtomicU64::new(0);

fn rand_byte() -> u8 {
    let mut x = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
        ^ SEED
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
}

/// Shred patterns: GNU default cycles through patterns; we use random bytes
/// per pass plus a final zero pass optionally.
#[derive(Debug, Default, Clone)]
pub struct ShredOpts {
    pub iterations: usize, // -n
    pub zero: bool,        // -z
    pub remove: bool,      // -u
    pub size: Option<u64>, // -s
}

/// Overwrite file contents. Returns bytes overwritten.
pub fn shred_file(path: &str, opts: &ShredOpts) -> io::Result<u64> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let len = opts
        .size
        .unwrap_or_else(|| f.metadata().map(|m| m.len()).unwrap_or(0));
    f.set_len(len)?;
    let passes = opts.iterations.max(1);
    let mut buf = vec![0u8; 65536.min(len.max(1) as usize)];
    let mut written = 0u64;
    for _ in 0..passes {
        f.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(buf.len() as u64) as usize;
            for b in buf[..chunk].iter_mut() {
                *b = rand_byte();
            }
            f.write_all(&buf[..chunk])?;
            written += chunk as u64;
            remaining -= chunk as u64;
        }
    }
    if opts.zero {
        f.seek(SeekFrom::Start(0))?;
        let zeros = vec![0u8; 65536.min(len.max(1) as usize)];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..chunk])?;
            written += chunk as u64;
            remaining -= chunk as u64;
        }
    }
    f.sync_all()?;
    drop(f);
    if opts.remove {
        std::fs::remove_file(path)?;
    }
    Ok(written)
}
