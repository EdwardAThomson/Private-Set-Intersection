# Private Set Intersection (PSI) C++

C++ port of the PSI protocol reference implementation, built on libsodium (ristretto255, XSalsa20-Poly1305) and the Blake3 C implementation, with deterministic tests, CLI tooling, and an HTTP endpoint for UI integration.

The project follows the same four-phase workflow as the JavaScript demo ([psi-demo](https://github.com/EdwardAThomson/psi-demo)), and the two implementations are kept in protocol parity: ristretto255 hash-to-group (unknown discrete log), one-way membership tags, and wire messages that carry no plaintext elements. The security analysis behind those choices is in `docs/security_hardening.md`. A legacy JS copy bundled under `reference/` predates them and is a visualisation aid only.

![Screenshot](Screenshot.png)

## Features
- Hash-to-group via ristretto255 `from_hash` (Elligator 2, unknown discrete log), H2 key derivation, and Blake3-based deterministic random derivation.
- Tag mode by default: Bob sends one-way BLAKE3 membership tags, so finalisation is O(A) hash lookups; the authenticated-secretbox variant remains available (`runPSIProtocol`).
- Wire messages contain only blinded points and fixed-size tags (or authenticated ciphertexts in secretbox mode); no plaintext elements ever leave a party.
- Phase-oriented PSI API (`psi_protocol`) with both newline and JSON serialization helpers.
- `psi_demo`: CLI walkthrough of sample units, printing plaintext values, serialized payloads, and per-phase timings.
- `psi_server`: HTTP service exposing `POST /psi`, returning JSON payloads and timing metrics ready for React integration.
- Multi-level mesh cascade (`src/mesh_psi.h`): coarse-to-fine tag-mode PSI over grid cells; see `docs/mesh_cascade.md`.
- Commit-reveal dispute layer, phase 1 (`docs/commit_reveal_spec.md`): opt-in deterministic derivation, seed-derived dummy padding, and signed transcripts. `psi_session` records a committed two-direction demo turn; `psi_audit` replays the transcript against the accused party's opening and prints a single HONEST / FRAUD / SIGNATURE-INVALID verdict.
- `psi_bench` and `psi_mesh_bench`: benchmarks comparing tag vs secretbox mode and cascade vs flat fine-grid PSI.
- GoogleTest suite covering helper behaviour, serialization round-trips, PSI flows, and error handling; run on every push via GitHub Actions CI.
- Multi-level grid encoding for visibility cells, mirroring the original JavaScript frontend.
- Web Worker-friendly HTTP layer so browsers stay responsive while the PSI backend runs in C++.

## Building
```bash
cmake -S . -B build
cmake --build build
cd build && ctest   # run tests
```

## Running the CLI Demo
```bash
./build/psi_demo
```

## Running the HTTP Server
```bash
./build/psi_server
```

# listens on http://localhost:8080/psi (POST)

> Sandbox note: opening sockets is blocked in some restricted environments; run the server on an unrestricted machine.

## Running the React Frontend
1. Build or start `psi_server` from the repo root (see above).
2. In a second terminal, launch the C++-only React demo:
   ```bash
   cd reference_cpp_only
   npm install          # first time only
   npm start
   ```
   The app opens at http://localhost:3000 and proxies PSI requests to `http://localhost:8080/psi`. To change the backend URL, set `REACT_APP_PSI_ENDPOINT` before running `npm start` or assign `window.__PSI_SERVER_ENDPOINT__` in `public/index.html`.
3. The legacy JavaScript demo remains in `reference/` if you need the original worker-based fallback.

## HTTP API
### Request
```json
POST /psi
Content-Type: application/json
{
  "bob_units":   [{"id": "u1", "x": 100.0, "y": 100.0}, ...],
  "alice_units": [{"id": "a1", "x": 150.0, "y": 150.0}, ...]
}
```

### Response
```json
{
  "bob_message": {"items": [{"tag": "<base64>"}, ...]},
  "alice_message": {"items": [{"blindedPoint": "<base64>"}, ...]},
  "bob_response": {"items": [{"transformedPoint": "<base64>"}, ...]},
  "intersection": ["450 450", ...],
  "timings_ms": {
    "bob_setup": <double>,
    "alice_setup": <double>,
    "bob_response": <double>,
    "alice_finalize": <double>
  }
}
```

## React Integration Sketch
```js
async function runPsi(bobUnits, aliceUnits) {
  const res = await fetch('http://localhost:8080/psi', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bob_units: bobUnits, alice_units: aliceUnits })
  });
  if (!res.ok) throw new Error('PSI request failed');
  return res.json();
}
```

## Threat Model
The protocol is private against honest-but-curious participants. A malicious participant can fabricate its input set and use the protocol as a membership oracle: it learns whether any element it chooses to probe with is in the honest party's set, and the honest party cannot distinguish a probe from a genuine input. Set cardinality also leaks from message counts. Binding inputs to prior commitments (dispute resolution) and padding sets to a fixed size are tracked in `ROADMAP.md`; see `docs/dispute_resolution_notes.md` for the design, which extends the commit-and-replay approach from [Preventing cheaters in Fog Of War Games](https://edward-thomson.medium.com/preventing-cheaters-in-fog-of-war-games-69f202fbe107) (2020) with the PSI-transcript binding suggested in a security review by the [xaya/fog-of-war](https://github.com/xaya/fog-of-war) authors, who also reported issues #1 and #2.

## Reports & Docs
- `docs/security_hardening.md`: the two 2026 security fixes (hash-to-group, wire privacy) and the tag-mode addendum.
- `docs/dispute_resolution_notes.md`: dispute-resolution design notes (commit-and-replay plus PSI-transcript binding).
- `docs/commit_reveal_spec.md`: draft specification of the commit-reveal dispute protocol.
- `docs/mesh_cascade.md`: the coarse-to-fine multi-level mesh cascade.
- `reports/psi_demo_report.md`: sample CLI run with payloads and timings.
- `reports/progress_2025-10-16.md`: daily progress summary.
- `docs/porting_plan.md`: original porting plan (superseded; kept as a historical record).

## Front-End Variants
- `reference/`: legacy React demo with automatic JavaScript worker fallback.
- `reference_cpp_only/`: C++-only React demo that forwards PSI requests through a lightweight Web Worker to the backend, exposes server timings in the UI, and refuses to fall back to the original browser implementation.

## License
Copyright (c) 2025-2026 Edward Thomson.

This library is free software under the [GNU Affero General Public License, version 3](LICENSE). You may use, study, change and share it. If you pass it on, or run a changed version as a service that others reach over a network, you must offer its source under the same license. It comes with no warranty.

For use on other terms, such as inside a closed product, a commercial license can be had from [Octonion Software](https://octonion.io). Contributions are by arrangement, so that this stays possible.

The libraries it builds on keep their own licenses: libsodium (ISC), and the BLAKE3 C implementation bundled under `third_party/blake3` (CC0-1.0 or Apache-2.0, from the [BLAKE3 project](https://github.com/BLAKE3-team/BLAKE3)).
