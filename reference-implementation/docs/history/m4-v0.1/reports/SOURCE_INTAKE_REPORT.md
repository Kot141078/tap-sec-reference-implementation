# Katy M4 — Source Intake Report

Run ID: `katy_m4_20260725_162031`  
Lineage ID: `urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782`

## Verdict

`PASS` for M4-G00 intake integrity. No hash mismatch was found.

The supplied root is `UNSIGNED` and has no external timestamp. This proves local byte integrity against the supplied root record, but it is not an owner-signature or external provenance claim.

## Bundle

- ZIP SHA-256 expected/actual: `c01fe819ad86ff64b207e5d91aee694a4750d536717104578bc1b96617a61ec1`
- `MANIFEST.json` SHA-256 expected/actual: `9fa792cc0c7c801bc39d542dfde37b078bb32e71a8e48f983c5a670b2eabae7e`
- ANCHOR SHA-256 expected/actual: `6afb7161d1c989b27cce9dd9f9873fdb78ed0be59fedf8250ca32bec4a749dac`
- Manifest payload: 37/37 files match by both size and SHA-256.
- Archive paths: no absolute or parent-traversal paths.
- ZIP integrity: `PASS`.
- Unlisted control files: only `MANIFEST.json`, `BUNDLE_ROOT.json`, and `BUNDLE_VALIDATION.json`.

The bundled validator was run with an explicit output outside immutable `INPUT/`; it reported 37 checked and zero failures.

## M3 base

- ZIP SHA-256 expected/actual: `6636a8674743ccc2eabd73d8cf6f1b11425d275e1b10574b35cccf36c0ba50f3`
- Internal ZIP integrity: `PASS`.
- Internal package manifest SHA-256 expected/actual: `ed43ffff1c2227e89d6b6b5141a8081515abd24b9fe8c921eab06965e48a7728`
- Internal payload verification: 470/470 files match by size and SHA-256.
- M3 remains `NOT_NORMATIVE`, `NOT_PRODUCTION_READY`, unsigned and not externally timestamped.

## Clean operational skeleton

A fresh public clone of `Kot141078/ester-clean-code` was created without importing any existing runtime tree. A separate detached worktree is fixed to:

- commit: `60891a8ffb788a2286c705b4e46491d143217af2`
- tree: `2841425639714373ead9d3444423e6cfbaf501a0`
- selection reason: exact reviewed commit from the controlling pin
- working tree at intake: clean

No memory, key, machine identity, witness state, conversation, database, vector store, prompt, environment, or authority state from Liya/Ester/Rita was copied.

## Verified execution prerequisites

- Ubuntu Noble cloud image SHA-256: `ffe6203da54deeb6db5d2a98a83f9ec8e55f149d3f7ba622e1abe5fa966ee3d6`
- Ubuntu checksum signature: `PASS`, key `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81`
- QEMU userspace: Ubuntu package `8.2.2`, exact package hashes recorded internally
- swtpm userspace: Ubuntu package `0.7.3`, exact package hashes recorded internally
- `tla2tools.jar` v1.7.4 SHA-1 expected/actual: `bee4a54f3ee3d4afc347c3240ec2d9e93b075104`
- rootless OpenJDK 21 runtime: available from exact Ubuntu packages

Only fixed canonical sources named by the contract or the official Ubuntu distribution were retrieved. No artifact was uploaded, published, pushed, messaged, or sent to a third party.

## Evidence

- `EVIDENCE/bundle_validation.json`
- `EVIDENCE/source_pin_verification.json`
- `EVIDENCE/INPUT_SHA256SUMS.txt`
- `EVIDENCE/m3_zip_integrity.txt`
- `EVIDENCE/toolchain_sha256s.txt`
- `EVIDENCE/toolchain_packages.tsv`
