# ENIGMA-X

**ENIGMA-X** is a rotor-evolved, post-quantum secure communication protocol designed for Web3 systems, IoT networks, and emerging 6G edge infrastructures.

It integrates:

- CRYSTALS-Kyber (Post-Quantum Key Encapsulation)
- CRYSTALS-Dilithium (Post-Quantum Signatures)
- ChaCha20-Poly1305 (AEAD Encryption)
- SHA3-based deterministic key evolution
- Stateful replay protection

The protocol is formally analyzed and empirically benchmarked.

---

## 📖 Research Context

ENIGMA-X explores a deterministic symmetric key evolution model inspired by rotor-based transformation systems, implemented using modern provable cryptographic primitives.

It is designed for:

- Post-quantum secure communication
- Decentralized Web3 identity environments
- Resource-constrained IoT deployments
- 6G edge and satellite-integrated networks

The full formal paper is available on arXiv (link to be added after submission).

---

## 🔐 Security Properties

ENIGMA-X provides:

- IND-CCA2 confidentiality (under Kyber security)
- SUF-CMA authentication (under Dilithium security)
- Forward secrecy via hash-based key chaining
- Replay resistance via epoch enforcement
- High entropy preservation (7.999941 bits/byte measured)
- Adversarial robustness via test suite validation

Security reduces to:

- MLWE hardness (Kyber)
- Dilithium signature security
- AEAD security of ChaCha20-Poly1305
- Random oracle model for SHA3

---

## 🏗 Architecture Overview

Each session maintains:
SessionState {
last_epoch: u32,
current_key: [u8; 32]
}

Key evolution:
K_{n+1} = SHA3(K_n || ciphertext_n || epoch_n)

Packet structure:

| version | epoch | nonce | kyber_ciphertext | encrypted_payload | signature |

---

## 🚀 Installation

### Requirements

- Rust (stable)
- Cargo

Install Rust:

```bash
curl https://sh.rustup.rs -sSf | sh

Clone repository:
git clone https://github.com/<your-username>/enigma-x.git
cd enigma-x

Build:
cargo build --release

Run:
cargo run --release


🧪 Testing

Run full test suite:
cargo test

Includes:

Replay attack rejection

Ciphertext tampering detection

Signature forgery rejection

Epoch rollback defense

Truncated packet handling

Random packet fuzz rejection

Large payload validation


📊 Benchmarking

Benchmarks use Criterion.rs.

Run:
cargo bench

Measured on x86_64 Linux (release mode):

Primitive	Mean Time
Kyber KeyGen	~21 µs
Kyber Encapsulation	~35 µs
Kyber Decapsulation	~28 µs
Dilithium Sign	~144 µs
Dilithium Verify	~70 µs
ChaCha20 1KB	~6 µs
Full Protocol (1KB)	~246 µs

Throughput ≈ 4.16 MB/s (post-quantum authenticated mode)


📈 Entropy Analysis

Rotor-derived keys were statistically evaluated:

Shannon entropy: 7.999941 bits/byte

Min-entropy: 7.964658 bits/byte

Raw rotor output can be exported and analyzed using:

Dieharder

NIST STS

ENT

🌐 Web3 Integration

ENIGMA-X can integrate with:

Decentralized Identifiers (DIDs)

On-chain public key registries

DAO-based key rotation

IPFS / libp2p transport layers

Dilithium public keys may be anchored to smart contracts for decentralized identity binding.

📡 IoT & 6G Edge Applications

Designed for:

IoT gateways

Secure firmware update channels

Satellite IoT uplinks

6G edge compute nodes

Session state footprint: 36 bytes
Minimal persistent state required.


📁 Project Structure
src/
 ├── lib.rs
 ├── main.rs
 ├── encrypt.rs
 ├── decrypt.rs
 ├── rotor.rs
 ├── session.rs
 └── packet.rs

benches/
 ├── crypto_bench.rs
 ├── protocol_bench.rs
 └── entropy_bench.rs

tests/
 ├── protocol_tests.rs
 └── adversarial_tests.rs

⚠ Disclaimer

ENIGMA-X is a research prototype.
It is not intended to replace TLS in production environments without further formal verification and third-party cryptanalysis.


📚 References

CRYSTALS-Kyber

CRYSTALS-Dilithium

SHA3 (Keccak)

ChaCha20-Poly1305

