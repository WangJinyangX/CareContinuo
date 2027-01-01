# Reproduction inputs and actual build recipe

Extract the exact upstream Jiter 0.19.0 sdist. Replace its root Cargo.lock and pyproject.toml with the provided maintained files, preserving the rest of the original source. The Cargo lock contains the five prior maintained coordinates plus Rustix 1.1.6 (only the final coordinate changed in the measured continuation).

The recorded build used Alpine 3.24 x86_64, CPython 3.13, Rust/Cargo 1.96.1-r0, GCC/libgcc 15.2.0-r5, musl 1.2.6-r4, patchelf 0.18.0-r3, binutils 2.45.1-r1 and the independently scoped Maturin 1.17.3 tool (ELF SHA-256 8fc998e44ac93b17b57d472d3847762955c9a71ad4d4e2a7bb53347c2bf685e3). Obtain the full exact current Cargo source closure via the embedded sources and separate source index, verified with the actual Cargo lock. Prepare the matching official Cargo cache; no unlocked resolution is part of the recorded build.

The actual native release command, with the approved Maturin executable and isolated environment, was:

    maturin build --release --locked --offline --compatibility musllinux_1_2 --auditwheel repair --interpreter /usr/local/bin/python3.13 --target x86_64-alpine-linux-musl --out wheel-out

The measured native tool and base are separate prerequisite roles, not part of this source/notice supplement. The actual test run completed 263 Rust tests and 35 Python tests. The original official fixture data and its independently measured tests are a separate validation role; the release build does not publish synthetic private test records. No bit-for-bit independent rebuild certification is claimed. The expected tested wheel SHA-256 is recorded in SOURCE-INDEX.json.

This is a source/notice component for the normal project source-first distribution, not an assertion of publication, final G07 acceptance, or a standalone installer.
