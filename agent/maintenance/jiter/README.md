# Maintained Jiter source and notices

This directory provides the source-side material for the distinct CareContinuo Jiter 0.19.0+jy10.1 CPython 3.13 musllinux 1.2 x86_64 derivative. The original PyPI Jiter 0.19.0 remains identifiable in uv.lock. Cargo.lock and maintained.pyproject.toml are the actual maintained source inputs. BUILD-RECIPE.md documents the measured build and separates its prerequisites and test evidence.

SOURCE-INDEX.json identifies the original upstream source and the 34 native Cargo SBOM-declared roles, with exact source URLs, checksums and notices. Paths under sources/ describe the separately assembled corresponding source supplement; those unmodified public source archives are not duplicated in this Git tree. Their original source URLs and hashes are given in the index. BUILD-TEST-LOCK-SOURCE-INDEX.json records the other 98 current locked registry sources separately and does not claim that they were redistributed or linked.

The bundled libgcc source, original/repaired library identity, exact GCC corresponding-source public release, and license texts are provided in SOURCE-INDEX.json and notices/libgcc/. The recorded repair changes the ELF SONAME and dynamic metadata, and the measured executable sections were preserved. The original package license declaration and GCC release license texts are retained without making a blanket Runtime Library Exception claim.

The local derivative wheel is a separate exact checked build input. See SOURCE-SUPPLEMENT.json for the local corresponding-source supplement identity; the final release is not asserted by this directory. Formal build, actual stage/final scans, business and release acceptance remain separate from publishing these source and notice materials.
