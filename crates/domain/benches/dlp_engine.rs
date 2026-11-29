#![allow(clippy::unwrap_used)]
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

use domain::dlp::engine::DlpEngine;
use domain::dlp::entity::{DlpPattern, default_patterns};

/// The first `n` patterns the open source agent ships. A pattern that is not
/// a built-in with its own expression needs a paid licence, which a bench of
/// the open source engine does not hold, so the bench measures those.
fn builtins(n: usize) -> Vec<DlpPattern> {
    let all = default_patterns();
    assert!(n <= all.len(), "only {} built-in patterns", all.len());
    all.into_iter().take(n).collect()
}

fn engine_with_patterns(n: usize) -> DlpEngine {
    let mut engine = DlpEngine::new();
    for pattern in builtins(n) {
        engine.add_pattern(pattern).unwrap();
    }
    engine
}

fn generate_data(size: usize, has_sensitive: bool) -> Vec<u8> {
    let mut data = Vec::with_capacity(size);
    let filler = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. ";

    while data.len() < size {
        if has_sensitive && data.len() == size / 2 {
            data.extend_from_slice(b"Card: 4111111111111111 SSN: 123-45-6789 ");
        }
        let remaining = size - data.len();
        let chunk = remaining.min(filler.len());
        data.extend_from_slice(&filler[..chunk]);
    }
    data.truncate(size);
    data
}

fn bench_scan_data(c: &mut Criterion) {
    let mut group = c.benchmark_group("dlp_scan_data");

    // Vary pattern count
    for &n_patterns in &[1, 5, 10] {
        let engine = engine_with_patterns(n_patterns);
        let data_1k = generate_data(1024, false);

        group.bench_with_input(
            BenchmarkId::new("no_match_1KB", n_patterns),
            &n_patterns,
            |b, _| {
                b.iter(|| engine.scan_data(black_box(&data_1k)));
            },
        );
    }

    // Vary data size with 5 patterns
    let engine = engine_with_patterns(5);
    for &size in &[1024, 10_240, 102_400] {
        let label = match size {
            1024 => "1KB",
            10_240 => "10KB",
            102_400 => "100KB",
            _ => unreachable!(),
        };

        let data_clean = generate_data(size, false);
        group.bench_with_input(
            BenchmarkId::new(format!("clean_{label}"), 5),
            &size,
            |b, _| {
                b.iter(|| engine.scan_data(black_box(&data_clean)));
            },
        );

        let data_sensitive = generate_data(size, true);
        group.bench_with_input(
            BenchmarkId::new(format!("sensitive_{label}"), 5),
            &size,
            |b, _| {
                b.iter(|| engine.scan_data(black_box(&data_sensitive)));
            },
        );
    }

    group.finish();
}

fn bench_reload(c: &mut Criterion) {
    let mut group = c.benchmark_group("dlp_reload");

    for n in [5, 10, default_patterns().len()] {
        let patterns = builtins(n);

        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter_batched(
                || (DlpEngine::new(), patterns.clone()),
                |(mut engine, patterns)| {
                    engine.reload(patterns).unwrap();
                },
                criterion::BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

criterion_group!(benches, bench_scan_data, bench_reload);
criterion_main!(benches);
