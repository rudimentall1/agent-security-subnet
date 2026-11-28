# Agent Security Subnet — Agent Instructions

- Read `README.md`, the relevant `docs/` material, and tests before changing miner, validator, replay, scoring, or chain code.
- Preserve deterministic reproduction: validator decisions must be independently replayable, and chain submission must remain gated by verified findings.
- Do not convert a tool's architecture diagnostics into mechanical code moves.
- The advisory structural scan is defined in `.github/workflows/architecture-audit.yml` and documented in `docs/ARCHITECTURE-QUALITY.md`.
- Scan findings are review prompts, not confirmed defects. Fix only findings that represent a real boundary or dependency problem.
- Do not add a blanket allowlist or use `--update-allow` to hide existing debt.
- This scan is not a security review and does not replace pytest, replay/adversarial tests, or chain API compatibility checks.
