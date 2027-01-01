# dbshield-core — Rust PostgreSQL & MySQL Wire-Protocol Engine, PII Masker & Virtual Shadow Database

[![Crates.io](https://img.shields.io/crates/v/dbshield-core.svg)](https://crates.io/crates/dbshield-core)
[![Docs.rs](https://img.shields.io/docsrs/dbshield-core)](https://docs.rs/dbshield-core)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

**`dbshield-core`** is the zero-GC Rust database wire-protocol inspection, dynamic PII masking, and copy-on-write shadow execution core powering **[DBShield](https://github.com/RitualDev-Lab/DBShield)** ([ritualdev.in/dbshield](https://ritualdev.in/dbshield/)) — the SQL guardrail firewall between autonomous AI coding agents and production databases.

Ships as both a Rust library (`rlib`) and C-compatible shared library (`cdylib`).

---

## Core Modules & Capabilities

| Module | Public API | Purpose |
|---|---|---|
| **`pg_protocol`** | `PgWireParser`, `FrontendMessage`, `PG_PROTOCOL_V3`, `PG_SSL_REQUEST`, `PG_CANCEL_REQUEST` | Zero-copy PostgreSQL Frontend/Backend v3.0 wire packet inspection (`Query`, `Parse`, `Bind`, `Execute`, `StartupMessage`, SSL/Cancel requests). |
| **`mysql_protocol`** | `MySqlWireParser`, `MySqlPacket`, `MySqlCommand` (`COM_QUERY`, `COM_INIT_DB`, `COM_PING`, `COM_QUIT`) | Low-overhead MySQL wire-protocol command framing and query extraction. |
| **`masking`** | `WirePiiMasker` | Deterministic, HMAC-SHA256 format-preserving pseudonymization for `EMAIL`, `PHONE`, `CREDIT_CARD`, `SSN`, and custom PII categories so relational joins stay intact without leaking raw PII to LLMs. |
| **`shadow`** | `VirtualShadowDatabase`, `VirtualTable`, `ShadowExecutionResult` | Copy-on-write in-memory sandbox that intercepts destructive SQL (`DROP TABLE`, `TRUNCATE`, `ALTER TABLE`, unqualified `DELETE` / `UPDATE`) and returns simulated execution metadata without mutating live production tables. |
| **`pool`** | `AsyncConnectionPool<T>`, `PoolConfig`, `PooledConnection<T>` | Async Tokio connection pool primitives for proxy upstream connections. |

---

## Installation

```bash
cargo add dbshield-core
```

Or add to your `Cargo.toml`:

```toml
[dependencies]
dbshield-core = "0.2.2"
```

---

## Quickstart Examples

### 1. Deterministic Format-Preserving PII Pseudonymization

```rust
use dbshield_core::WirePiiMasker;

fn main() {
    let masker = WirePiiMasker::new("org-secret-salt");

    // Same input + salt produces the same pseudonym (preserving relational joins)
    let masked_email = masker.pseudonymize("alice@acme.io", "EMAIL");
    let masked_phone = masker.pseudonymize("+1 (555) 123-9876", "PHONE");
    let masked_card = masker.pseudonymize("4242-4242-4242-4242", "CREDIT_CARD");

    println!("email={masked_email} phone={masked_phone} card={masked_card}");
}
```

### 2. Virtual Shadow Database Isolation for Destructive SQL

```rust
use dbshield_core::VirtualShadowDatabase;

fn main() {
    let shadow = VirtualShadowDatabase::new();
    shadow.register_table("customers", vec!["id".into(), "email".into()]);

    let query = "DROP TABLE customers;";
    if shadow.should_shadow(query) {
        let res = shadow.execute_shadow(query);
        println!(
            "Shadow isolated={} tag={} time={}us",
            res.was_shadow_isolated, res.command_tag, res.execution_time_us
        );
    }
}
```

### 3. Zero-Copy PostgreSQL Wire Inspection

```rust
use dbshield_core::PgWireParser;

fn inspect_startup(packet: &[u8]) {
    if PgWireParser::is_ssl_request(packet) {
        println!("PostgreSQL SSL negotiation requested");
    } else if PgWireParser::is_startup_message(packet) {
        let params = PgWireParser::parse_startup_params(packet);
        println!("Client startup params: {:?}", params);
    }
}
```

---

## DBShield Ecosystem

- **CLI, MCP Firewall & Wire Proxy (`npm`):** `npx -y @ritualdev-lab/dbshield` (`dbshield protect`, `dbshield create-ai-role`, `dbshield run -- <cmd>`)
- **Python SDK (`PyPI`):** `pip install dbshield-defense`
- **Docs & Enterprise Fleet Governance:** [ritualdev.in/dbshield](https://ritualdev.in/dbshield/) · [github.com/RitualDev-Lab/DBShield](https://github.com/RitualDev-Lab/DBShield)

---

## License

MIT © [RitualDev Lab](https://github.com/RitualDev-Lab/DBShield)
