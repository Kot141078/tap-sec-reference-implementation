# G12 TLC help-preflight repair v0.3.2.2

This source revision addresses the fail-closed run `katy_m4_g12_repair_resume_20260726_190000`.

The pinned `tla2tools.jar` checksum matched and Java started successfully. TLC then emitted a complete help page containing `NAME`, `SYNOPSIS`, `OPTIONS`, and its version banner, but the CLI returned exit status `1`. The v0.3.2.1 runner treated every non-zero help status as a toolchain failure and stopped before SANY or model execution.

The repair changes the preflight contract:

- the JAR remains pinned by SHA-1 and SHA-256;
- Java is supplied through an explicit `--java` path and the resolved executable hash is recorded;
- TLC help is diagnostic, not itself the formal gate;
- `-h` is attempted first and `-help` is retained as a compatibility fallback;
- help return codes `0` and `1` are admissible only when the semantic TLC help signature is present;
- timeouts, class-loading errors, missing help markers, and other return codes remain typed failures;
- SANY and the safe/unsafe TLC profiles remain the authoritative functional checks;
- no VM boot, overlay creation, runtime campaign, or public release is allowed until the complete formal suite passes.

Local source validation for this candidate covered the original 51 targeted tests plus 7 new preflight tests, for 58 targeted tests total. Actual TLC execution is not claimed in the ChatGPT sandbox because the checksum-pinned JAR is not present here.
