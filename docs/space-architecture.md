# ChivyxGurad Space Architecture (Section 25)

**Status:** Research-only aerospace intelligence and verifiable scientific evidence extension built strictly on top of the verified P0/P1 Stellar release assurance platform. **Not flight-certified, not for operational spacecraft command or collision-avoidance maneuvers.**

---

## 1. Crate Boundaries & Dependency Graph

All 7 Phase 5 aerospace crates and the Phase 6 evidence/registry boundary form a strict acyclic graph:

```text
crates/protocol (no_std: SpaceEvidenceManifestV1, Digest32, KeyId)
 ├── crates/crypto (SHA-256, Ed25519, ML-DSA-65)
 ├── contracts/guard-interface (no_std: PolicyConfig, verify_hybrid_signatures)
 │    └── contracts/space-evidence-registry (no_std Soroban registry for SpaceEvidenceManifestV1)
 └── crates/space-data (canonical domain types, OCM/CDM/TLE/OMM parsers, frame/unit checks)
      ├── crates/conjunction (3-stage sieve, batched arrays, Brent TCA, RIC decomposition)
      ├── crates/collision-pc (Foster 2D-Pc, Chan 1997 series, PcMax surrogate, applicability gates)
      │    └── crates/credibility (1s brute-force oracle, noncentral-chi2/MC check, precision/recall)
      ├── crates/space-weather (NOAA SWPC Kp/F10.7/alerts, IONEX/TEC grid, pass-quality heuristic)
      │    └── crates/ground-pass (mako-sgp4 propagation, WGS-84 topocentric AOS/LOS/elevation)
      ├── crates/risk-ai (chronological CDM grouping, baselines, skip-connection LSTM evaluation + OOD)
      └── crates/space-evidence (SpaceEvidencePacket, hybrid signing, crypto-vs-science verification)
```

---

## 2. Crate Interface Contracts

1. **`crates/space-data` (`chivyxgurad-space-data`)**:
   - Canonical types: `Ephemeris`, `StateVector`, `Covariance6x6`, `ReferenceFrame` (`Teme`, `Gcrf`, `Itrf`), `TimeScale` (`Utc`, `Tai`, `Tt`), `DataQualityFlag`, `ConjunctionCase`, `WeatherSnapshot`, `PassRecord`, `RiskSequence`, `SpaceEvidenceReport`.
   - Parsers (`parse_ocm_json`, `parse_cdm_json`, `parse_tle`, `parse_omm_json` via `mako-sgp4` MIT): validate monotonic epochs, finite numbers, positive-definite covariance, and refuse incompatible frame/unit mixing.

2. **`crates/conjunction` (`chivyxgurad-conjunction`)**:
   - `EphemerisBatch` (contiguous columnar `f64` arrays for vectorized/batched evaluation).
   - Stage A (apogee/perigee altitude filter), Stage B (padded coarse-grid sieve `D + v_rel_max * dt / 2`), Stage C (Brent/secant TCA root finding on `g(t) = 2 * dr · dv`), RIC miss-vector decomposition, and explicit `CoverageStatus` (`Complete` vs `IncompleteGap`).

3. **`crates/collision-pc` (`chivyxgurad-collision-pc`)**:
   - `EncounterPlane` projection + 2×2 positive-definite check + `v_rel >= 100 m/s` applicability gate.
   - `compute_foster_2d_pc` (principal-frame analytic `erf` + adaptive 1D quadrature), `compute_chan_pc` (Rician series with convergence diagnostics + Foster disagreement metric), `compute_pc_max` (`R^2 / (e * d^2)` labeled `IsotropicSurrogateOnly`), returning `PcStatus::Unavailable(Reason)` whenever covariance, radius, or short-encounter assumptions are invalid.

4. **`crates/credibility` (`chivyxgurad-credibility`)**:
   - Independent dense 1-second brute-force oracle harness over synthetic scenes (planted conjunctions, near-misses, GEO/Molniya decoys, epoch gaps).
   - Computes `Recall`, `Precision`, `F1` (`Option<f64>` — `None` on zero denominator, never fabricated 100%), TCA/miss-distance error bounds, isotropic noncentral-χ² / Monte Carlo Foster verification, and exact dataset/config SHA-256 commitments.

5. **`crates/space-weather` (`chivyxgurad-space-weather`)**:
   - Offline NOAA SWPC Kp, F10.7, and geophysical alert snapshot parsers with explicit observation/forecast classification and age/staleness checks.
   - IGS IONEX/TEC grid parser with spatial/temporal bounds checking (`TecAvailability::Available` vs `Unknown`/`Stale`/`OutOfCoverage` — never substituting `0.0`).
   - Versioned transparent 0–100 `PassQualityHeuristic` with per-component breakdown and `config_hash` (strictly original thresholds, non-operational disclaimer).

6. **`crates/ground-pass` (`chivyxgurad-ground-pass`)**:
   - `mako-sgp4` propagation (MIT, `#![no_std]`/`std`, zero `chrono`) + GMST TEME->ECEF->WGS-84 topocentric SEZ horizon geometry for research stations (`GroundStation`), reporting AOS, LOS, max elevation, duration, and TLE staleness flags, paired with `space-weather` into `PassRecord`.

7. **`crates/risk-ai` (`chivyxgurad-risk-ai`)**:
   - Chronological CDM `RiskSequence` constructor grouped strictly by `event_id` and sorted by `issued_at` timestamp (preventing event/future data leakage).
   - Deterministic baselines (`PersistenceModel`, `RollingLinearTrend`) + original pure-Rust `SkipConnectionLstm` forward model and evaluation suite (`MAE`, `RMSE`, confusion matrix, calibration summary, and OOD abstention flag).

8. **`crates/space-evidence` & `contracts/space-evidence-registry` (Phase 6)**:
   - Binds `SpaceEvidenceReport`, dataset hash, and model/config hash into the 308-byte `SpaceEvidenceManifestV1` (`CHIVYXGURAD/SPACE-EVIDENCE/V1`, `OperationKind::SpaceEvidence = 5`).
   - `contracts/space-evidence-registry` (`#![no_std]` Soroban contract) enforces pinned Ed25519 + Protocol 30 ML-DSA-65 (`ml_dsa_65_verify` with empty context `b""`), network/registry binding, `policy_epoch`, monotonic `evidence_seq`, and `expires_at_ledger`, strictly rejecting `ReleaseManifestV1` (`ContractUpgrade`) payloads.
   - Verifier output explicitly separates `cryptographically_verified` from `scientifically_validated`.
