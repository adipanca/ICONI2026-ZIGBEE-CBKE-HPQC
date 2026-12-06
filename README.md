# ICONI 2026 — Hybrid Post-Quantum Migration of Zigbee Smart Energy CBKE

ProVerif models and verification logs for the paper
**"Hybrid Post-Quantum Migration of Zigbee Smart Energy CBKE"** (ICONI 2026).

The models compare three variants of Zigbee Smart Energy Certificate-Based Key Establishment (CBKE):

| Variant | Description |
|---|---|
| `classic` | CBKE as standardised: ECQV implicit certificates (M1/M2), ECMQV (M3/M4), key confirmation MAC_I / MAC_R (M5/M6) |
| `opt1` | Option 1 — hybrid confidentiality: ephemeral ML-KEM (PK_KEM in M3, C_KEM in M4); MacK ‖ LK_IR = KDF(Z ‖ k_KEM ‖ TH) |
| `opt2` | Option 2 — hybrid authentication: Option 1 plus static ML-KEM keys in pre-provisioned, CA-signed Cert^PQ, referenced by ref = H(Cert^PQ) in M1/M2; C_R in M3, C_I in M4; KDF(Z ‖ k_KEM ‖ k_R ‖ k_I ‖ TH) |

## Requirements

* [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05
* Python 3 (only to regenerate the models)

## Running

```bash
python3 gen_pv.py models_regen      # regenerate all models from the generator
proverif models/classic_base.pv     # run one model
./run_all.sh                        # run every model in models/, logs go to logs_rerun/
```

Option 2 models are the slowest (about 10–25 min each on a 2-core VM); classic and Option 1 finish in seconds to a few minutes.

## Adversary scenarios (file suffix)

| Suffix | Adversary | Queries |
|---|---|---|
| `_base` | Dolev–Yao attacker controlling the network + one compromised registered device E | mutual authentication (injective agreement on ID_I, ID_R, LK_IR, both directions), confidentiality of data under LK_IR, secrecy of ID_I |
| `_keys` | as `_base` | secure key exchange: `query secret` on MacK and LK_IR of honest sessions |
| `_fs` | phase 1 reveals all long-term keys (sk_I, sk_R, dk_I, dk_R) | forward secrecy (data under past LK_IR) |
| `_kciI` / `_kciR` | long-term keys of I (resp. R) leaked; only the uncompromised party counts as honest peer | KCI resistance (injective agreement of the other side) |
| `_hndl` | passive quantum attacker: phase 1 reveals **all** ECC secrets (static, CA, ephemeral x, y) | confidentiality / forward secrecy after quantum break (harvest-now, decrypt-later) |
| `_hndlkeys` | as `_hndl` | `query secret` on MacK and LK_IR |
| `_hndlmk_I` / `_hndlmk_R` (opt2) | as `_hndl` | MacK secrecy via a fresh secret encrypted under MacK (used because `opt2_hndlkeys` did not terminate within 4000 s) |
| `_qauth` | active quantum attacker: all ECC private keys (devices + CA) known from the start | mutual authentication |
| `_qkciI` / `_qkciR` (opt2) | active quantum attacker + leaked long-term ML-KEM key of I (resp. R) | KCI resistance |

Replay protection and unknown key-share (UKS) resistance follow from the injective agreement on (ID_I, ID_R, LK_IR).
Identity concealment (`query attacker(idA)`) fails in all variants, as expected: CBKE sends certificates in clear and does not aim to hide identities.

Files `opt2_base_secR`, `opt2_base_idA`, `opt2_hndl_secR` and `opt1_hndlkeys_R` contain the same model as their parent file with a single query, split off to run in parallel.

## Results (Table 2 of the paper)

● = proved, ○ = attack found.

| Adversary | Property | Classic | Opt. 1 | Opt. 2 |
|---|---|---|---|---|
| Classical Dolev–Yao | Mutual authentication | ● | ● | ● |
| | Secure key exchange (MacK, LK_IR) | ● | ● | ● |
| | Confidentiality | ● | ● | ● |
| | Forward secrecy | ● | ● | ● |
| | KCI resistance | ● | ● | ● |
| | Replay protection / UKS resistance | ● | ● | ● |
| Passive quantum (HNDL) | Secure key exchange | ○ | ● | ● |
| | Confidentiality / forward secrecy | ○ | ● | ● |
| Active quantum (CRQC) | Mutual authentication | ○ | ○ | ● |
| | KCI resistance | ○ | ○ | ● |
| | Replay protection / UKS resistance | ○ | ○ | ● |

Raw ProVerif output is in `logs/` (`*.out`); `*.time` holds `<exit code> <seconds>`.
`logs/opt2_base.out` and `logs/opt2_hndl.out` are from runs stopped after their first queries; the remaining queries were completed in the split files.
`logs/opt2_hndlkeys.out` is a run that hit the 4000 s timeout without a result (see `_hndlmk` above).

## Modelling abstractions

* **ECQV**: ProVerif's Diffie–Hellman equational theory has no point addition, so the reconstruction PK = H(Cert)·P + PK_CA is abstracted as a CA-bound mapping from identity to public key (`mkcert` / `recon`). Only the CA can bind an identity to a key and only the owner knows the private key; algebraic attacks on ECQV itself are out of scope.
* **ECMQV**: modelled as the hash of the implicitly authenticated Diffie–Hellman terms (y·X, sk_R·X, y·PK_I) (written `exp(·,·)` in the models).
* **ML-KEM**: ideal KEM (`kempk`, `kemct`, `kemss`, `decap`).
* **Cert^PQ store**: authentic, pre-provisioned binding from identity to static ML-KEM key (private function `pqdk`).
* Fresh names are generated at the start of each role to keep ProVerif's saturation terminating; this does not change the protocol semantics.

The models in `models/` are exactly the files that produced the logs. The current `gen_pv.py` additionally emits the bindings used by the `_keys`, `_hndlkeys` and KCI scenarios, so regenerated `_base`, `_fs`, `_hndl` and `_qauth` files differ from the logged ones only by unused `let` bindings.
