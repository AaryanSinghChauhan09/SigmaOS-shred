use pretty_assertions::assert_eq;
use sigmaos_shred::{shred_file, ShredOpts};
use std::fs;

#[test]
fn overwrites_content() {
    let p = std::env::temp_dir().join(format!("sigshred-{}", std::process::id()));
    fs::write(&p, b"secret data here").unwrap();
    let o = ShredOpts {
        iterations: 1,
        ..Default::default()
    };
    shred_file(p.to_str().unwrap(), &o).unwrap();
    let after = fs::read(&p).unwrap();
    assert_ne!(after, b"secret data here");
    assert_eq!(after.len(), b"secret data here".len());
    let _ = fs::remove_file(&p);
}

#[test]
fn zero_pass_blanks() {
    let p = std::env::temp_dir().join(format!("sigshredz-{}", std::process::id()));
    fs::write(&p, b"data").unwrap();
    let o = ShredOpts {
        iterations: 0,
        zero: true,
        ..Default::default()
    };
    shred_file(p.to_str().unwrap(), &o).unwrap();
    assert_eq!(fs::read(&p).unwrap(), vec![0u8; 4]);
    let _ = fs::remove_file(&p);
}

#[test]
fn remove_deletes() {
    let p = std::env::temp_dir().join(format!("sigshredr-{}", std::process::id()));
    fs::write(&p, b"data").unwrap();
    let o = ShredOpts {
        iterations: 0,
        remove: true,
        ..Default::default()
    };
    shred_file(p.to_str().unwrap(), &o).unwrap();
    assert!(!p.exists());
}
