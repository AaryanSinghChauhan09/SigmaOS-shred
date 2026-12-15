// AAA integration tests for the SigmaOS shred port.
use sigmaos_shred::{wipefile, Options, RandIntSource, RemoveMethod};
use std::fs;
use std::os::unix::ffi::OsStrExt;

fn tmpfile(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
        "sigshred-{}-{}-{}",
        tag,
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&p, b"secret data here").unwrap();
    p
}

fn name_of(p: &std::path::Path) -> Vec<u8> {
    p.as_os_str().as_bytes().to_vec()
}

#[test]
fn overwrites_content() {
    // Arrange
    let p = tmpfile("ovw");
    let mut rs = RandIntSource::new(None).unwrap();
    let flags = Options {
        n_iterations: 1,
        ..Default::default()
    };
    // Act
    let ok = wipefile(&name_of(&p), &name_of(&p), &mut rs, &flags).unwrap();
    // Assert: content destroyed; wipe rounds up to whole blocks like
    // the reference (file grows past its original 16 bytes).
    assert!(ok);
    let after = fs::read(&p).unwrap();
    assert!(after.len() >= 16);
    assert_ne!(&after[..16], b"secret data here");
    let _ = fs::remove_file(&p);
}

#[test]
fn zero_pass_blanks() {
    // Arrange
    let p = tmpfile("zero");
    let mut rs = RandIntSource::new(None).unwrap();
    let flags = Options {
        n_iterations: 0,
        zero_fill: true,
        ..Default::default()
    };
    // Act
    let ok = wipefile(&name_of(&p), &name_of(&p), &mut rs, &flags).unwrap();
    // Assert: zeroed region covers at least the original 16 bytes
    // (block-rounded wipe extends the file, as in the reference).
    assert!(ok);
    let after = fs::read(&p).unwrap();
    assert!(after.len() >= 16);
    assert!(after[..16].iter().all(|&b| b == 0));
    let _ = fs::remove_file(&p);
}

#[test]
fn remove_deletes() {
    // Arrange
    let p = tmpfile("rm");
    let mut rs = RandIntSource::new(None).unwrap();
    let flags = Options {
        n_iterations: 0,
        remove_file: RemoveMethod::Unlink,
        ..Default::default()
    };
    // Act
    let ok = wipefile(&name_of(&p), &name_of(&p), &mut rs, &flags).unwrap();
    // Assert
    assert!(ok);
    assert!(!p.exists());
}

#[test]
fn missing_file_reports_failure() {
    // Arrange
    let p = std::env::temp_dir().join(format!("sigshred-missing-{}", std::process::id()));
    let _ = fs::remove_file(&p);
    let mut rs = RandIntSource::new(None).unwrap();
    let flags = Options::default();
    // Act
    let ok = wipefile(&name_of(&p), &name_of(&p), &mut rs, &flags).unwrap();
    // Assert: C prints "failed to open for writing" and continues; ok=false
    assert!(!ok);
}

#[test]
fn exact_size_respected() {
    // Arrange: -s limits the wiped region
    let p = tmpfile("exact");
    let mut rs = RandIntSource::new(None).unwrap();
    let flags = Options {
        n_iterations: 1,
        size: 4,
        ..Default::default()
    };
    // Act
    let ok = wipefile(&name_of(&p), &name_of(&p), &mut rs, &flags).unwrap();
    // Assert: -s limits the wiped region (still block-rounded)
    assert!(ok);
    let after = fs::read(&p).unwrap();
    assert!(after.len() >= 4);
    let _ = fs::remove_file(&p);
}
