# dbshield-core (Ruby SDK)

Official Ruby SDK for **[DBShield](https://github.com/RitualDev-Lab/DBShield)** — SQL AST guardrails, PII & credential masking, ActiveRecord/PG/MySQL proxy configuration, and CLI bridge.

## Installation

```bash
gem install dbshield-core
```

Or add to your `Gemfile`:

```ruby
gem "dbshield-core", "~> 0.3"
```

## Quickstart

```ruby
require "dbshield"

# 1. Validate SQL queries in-process before execution
guard = DBShield::Guard.new(safety_tier: "BALANCED")
guard.validate!("DELETE FROM users;") # raises DBShield::SecurityViolation

# 2. Mask PII & credentials in logs and query results
masker = DBShield::PiiMasker.new
safe_row = masker.redact_record({ email: "alice@acme.io", ssn: "123-45-6789" })

# 3. Route ActiveRecord / PG / MySQL through the DBShield wire proxy
proxy_cfg = DBShield::ProxyConfig.activerecord_config(
  adapter: "postgresql",
  host: "prod.internal",
  port: 5432,
  database: "app"
)
# => { adapter: "postgresql", host: "127.0.0.1", port: 5433, database: "app" }
```
