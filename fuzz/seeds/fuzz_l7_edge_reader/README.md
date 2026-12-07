# Seeds for `fuzz_l7_edge_reader`

Each `.bin` file is one first segment real clients wrote, recorded by
`crates/adapters/tests/fixtures/l7-first-segment/make-fixtures.sh`, behind
the two bytes the target reads as its rule: `06 00` is an HTTP deny with no
pattern, `16 00` a TLS deny on an exact server name. The fuzzer starts from
requests and ClientHellos the reader fully reads, so it spends its time on
cuts and lengths that disagree rather than on finding a valid shape.

    cargo +nightly fuzz run fuzz_l7_edge_reader fuzz/corpus/fuzz_l7_edge_reader fuzz/seeds/fuzz_l7_edge_reader

Regenerate after re-recording the fixtures:

    fx=crates/adapters/tests/fixtures/l7-first-segment
    for f in curl-get curl-post; do { printf '\x06\x00'; cat "$fx/$f.bin"; } > "fuzz/seeds/fuzz_l7_edge_reader/$f.bin"; done
    for f in openssl-hybrid openssl-classical chrome; do { printf '\x16\x00'; cat "$fx/$f.bin"; } > "fuzz/seeds/fuzz_l7_edge_reader/$f.bin"; done

The first directory is where the fuzzer writes what it finds and is ignored by
git; the second is read only.
