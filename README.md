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

## Verify the executable entries

Run the [entry check](scripts/verify_profile_entries.sh) from the repository
root with Bash, jq and a current `cellc` on PATH. Set `CELLC` to select a
specific compiler. The script builds in a temporary directory.

```bash
./scripts/verify_profile_entries.sh
```

At [CellScript 97d7eacd5](https://github.com/CellScript-Labs/CellScript/commit/97d7eacd5201e3518bbf7c038a28f24826556cbc)
the eight frozen packages expose 19 entries. The
[expected inventory](scripts/profile_entries.tsv) also covers four standalone
lifecycle actions and the standalone BTC authority Lock. The Lock occurs
in two source roots. Each row identifies the profile, source, kind and
entry name. The check reads the package inventory from assembly metadata,
selects each entry separately, requires independent verification of the
emitted ELF and compares its bytes with a compiled control. The five
standalone rows use direct source compilation.

For one package entry, run the following from the repository root.

```bash
cd agreement-profile-v0
cellc build --frozen --target riscv64-elf --target-profile ckb \
  --entry-action originate_agreement --artifact-assurance independent
cellc verify-artifact build/nova_agreement_type.elf --artifact-assurance independent
```

Use `--entry-lock btc_authority` for the MVP Lock. Seven package builds
without explicit selection retain uncalled entry functions with borrowed
inputs. Independent verification rejects these at `V2420`. Keep the entry
selection explicit. These checks cover executable binding and lowering.
They supply no node execution or deployment evidence.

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
