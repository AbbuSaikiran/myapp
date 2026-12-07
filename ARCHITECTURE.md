# SYBRAI CBIE Architecture & Next-Step Spec

## Architecture Decision: TypeScript as Executable Spec & Test Oracle

Per **SYBRAI Core Model Design – PDR v1.2**, the production system separates:
- **Endpoint Agent (`PROPOSED`, Phase 3):** Rust/C++ core + Windows kernel minifilter / ETW collector.
- **Core Server (`PROPOSED`, Phase 4–5):** Python/FastAPI service for L3/L4 ML inference, calibration, registry, and PostgreSQL with row-level security.

The TypeScript implementation in `src/lib/cbie/` serves as the **executable specification and test oracle** for:
- Section 5 sliding-window feature schema
- Section 6–7 detection cascade (`L0`–`L3`), calibration, fusion, and `Abstain / Escalate`
- Section 8 deception allowlisting
- Section 9 7-rung reversibility ladder & Critical Server Guard
- Section 12 SYBRAI-Bench evaluation protocol
- Section 14–15 security hardening and data minimization

## Cross-Language Telemetry Contract

- Canonical JSON Schema (Draft 2020-12): `schemas/telemetry-envelope.v1.json` (`schemaVersion: "1.0.0"`)
- TypeScript runtime validator: `src/lib/cbie/schema.ts`
- Future Python/FastAPI and Rust collectors must validate and emit payloads conforming strictly to `schemas/telemetry-envelope.v1.json`.

## Deferred UI Polish

Per roadmap priority, React Bits Pro block installation, billing UI polish, and production OAuth/SAML provider integrations remain deferred until after Step 6 (real Phase 0 lab baseline metrics).
