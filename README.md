# NovaSeal

NovaSeal is a collection of CellScript protocol profiles for sealing, transferring, and proving CKB state with Bitcoin-aware evidence.

Use this repository if you want to inspect or build from the protocol packages themselves: the `.cell` contracts, schema notes, fixtures, proof plans, and devnet evidence tooling are all here. NovaSeal is maintained in its own Git repository.

## Core Model

NovaSeal treats a seal as a typed state claim, not just as a signature check. A profile defines the CKB Cell shape, the intent or receipt data that must be committed, and the authority evidence that makes a transition acceptable.

Most profiles follow the same pattern:

```text
old sealed state + intent/evidence + authorised action = new state or receipt
```

The Bitcoin-facing profiles add an explicit cross-chain boundary. They do not ask CKB to become Bitcoin; they bind CKB transitions to Bitcoin transaction, UTXO, SPV, wallet-signing, or attestation evidence that can be reviewed separately. That is why schema files, fixtures, proof-plan mappings, and devnet scripts live beside the CellScript source instead of being treated as after-the-fact examples.

## What Is Inside

| Path | What it gives you |
| --- | --- |
| `v0-mvp-skeleton/` | The original NovaSeal v0 MVP shape: BTC-authorised CKB Cell transitions, receipt proofs, and verifier shell work. |
| `agreement-profile-v0/` | A CKB-native agreement profile for pre-agreed terminal settlement paths. |
| `fungible-xudt-profile-v0/` | xUDT issue, transfer, and settlement lifecycle examples. |
| `rwa-receipt-profile-v0/` | Receipt materialisation and claim/settlement lifecycle examples for RWA-style flows. |
| `btc-transaction-commitment-profile-v0/` | A public BTC transaction commitment seal profile. |
| `btc-utxo-seal-profile-v0/` | A single-use BTC UTXO closure seal profile. |
| `dual-seal-profile-v0/` | A combined BTC UTXO closure plus CKB maturity profile. |
| `fiber-candidate-profile-v0/` | Candidate settlement modelling for Fiber-facing flows. |
| `scripts/` | Local evidence, wallet-vector, SPV, attestation, and devnet tooling. |

## Quick Start

Build the compiler from the [CellScript `0.40` branch](https://github.com/CellScript-Labs/CellScript/tree/0.40)
and put the resulting `cellc` on your PATH.

```bash
cargo build --locked -p cellscript --bin cellc
```

These packages use Edition 2027 with the authoring-v16 source contract.
The migration from [611b104](https://github.com/CellScript-Labs/NovaSeal/commit/611b104f3b9a5749e6247c6c6cd2f79ecb265a4c)
made 235 existing exports explicit across 17 source files. Thirteen
receipt declarations represent ordinary stored records. They now use
`pub resource` with their existing capabilities. None declares a claim
result or accepts a claim operation. All eight package locks changed.
Field order, executable statements and the external verifier sources
were preserved.

Lifecycle Cell-data commitments use `ckb::cell_data_blake2b_span` over the
complete data, with an explicit 512-byte bound. This computes a raw CKB
Blake2b digest, including for empty data. It is separate from loading the
consensus `DATA_HASH` field; CKB specifies Cell-data loading and field loading
as distinct operations in [RFC 0009](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0009-vm-syscalls/0009-vm-syscalls.md#load-cell-by-field).
Fixed 32-byte Cell slices and Script args use raw-byte APIs followed by
`Hash::from_bytes` when a nominal Hash value is required. That conversion does
not compute a digest or authenticate the bytes.

Then build or check an individual profile:

```bash
cd v0-mvp-skeleton
cellc check --frozen --target-profile ckb
cellc build --frozen --target riscv64-asm --target-profile ckb
```

At [CellScript 4b653752c](https://github.com/CellScript-Labs/CellScript/commit/4b653752c8dafea7e0f4ea74c067bb3c1440216a)
all eight profiles passed the frozen checks and lowered to RISC-V assembly.
Independent ELF builds stopped at `V2420`. Five profiles lack a checked
caller for a borrowed fixed hash input. The two Bitcoin profiles and the
MVP skeleton lack private stack provenance in BLAKE2b compression.
These checks provide no independent ELF or node approval.

For a package-level integrity check, run:

```bash
cellc package verify --json
```

Some profiles include CKB VM harnesses and devnet scripts. Those checks need a local CKB toolchain, a local node, or the environment variables described in the relevant profile docs.

## Evidence and Safety Notes

NovaSeal is deliberately evidence-heavy. The profile directories include positive and negative fixtures, schema documents, proof-plan mappings, and audit status notes because protocol claims are only useful when they can be checked.

Treat the repository as source and local evidence, not as a blanket mainnet deployment claim. Public deployment, live-cell identity, Bitcoin SPV evidence, and external attestation requirements are documented separately in the profile docs.

## Relationship to CellScript

CellScript is the compiler and package toolchain. NovaSeal is a set of protocol packages built with it.

Check out NovaSeal beside the CellScript compiler repository and keep the compiler available as `cellc`. The two repositories have independent Git histories and branches.

## Useful Next Reads

- `v0-mvp-skeleton/README.md`
- `v0-mvp-skeleton/docs/AUDIT_STATUS.md`
- `agreement-profile-v0/docs/AGREEMENT_PROFILE.md`
- `DEVNET_FULL_ACCEPTANCE_RUNBOOK.md`
