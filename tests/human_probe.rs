//! human_readable spot-checks against gnulib human.c output observed
//! from GNU shred -v progress lines (floor | autoscale | SI | base1024 | B).

#[test]
fn human_readable_progress_strings() {
    let opts = 2 | 16 | 128 | 32 | 256; // FLOOR|AUTOSCALE|SI|BASE_1024|B
    let cases: &[(u128, &str)] = &[
        (1 << 20, "1.0MiB"),
        (3 << 20, "3.0MiB"),
        (49 << 20, "49MiB"),
        (204 << 20, "204MiB"),
        (522 << 20, "522MiB"),
        (917 << 20, "917MiB"),
        (6u128 << 30, "6.0GiB"),
        (9u128 << 30, "9.0GiB"),
    ];
    for (v, want) in cases {
        assert_eq!(sigmaos_shred::human_readable(*v, opts, 1, 1), *want);
    }
}
