# DBShield Python SDK

> **SQL AST firewall, destructive DDL blocker, transaction rollback sandbox & PII masker for AI agents in Python (`py.typed`).**

[![PyPI version](https://img.shields.io/pypi/v/dbshield-defense.svg?style=flat-square&color=3775A9)](https://pypi.org/project/dbshield-defense/)
[![Typed](https://img.shields.io/badge/Typing-py.typed-blue?style=flat-square)](https://typing.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://github.com/RitualDev-Lab/DBShield/blob/main/LICENSE)

<p align="center">
  <img src="https://raw.githubusercontent.com/RitualDev-Lab/DBShield/main/assets/demo.gif" alt="DBShield SQL AST Firewall & Guardrail Demo" width="820" />
</p>

## ⚡ Features

- **SQL AST Firewall**: Blocks `DROP TABLE`, `TRUNCATE`, tautologies (`WHERE 1=1`), and unindexed full-table scans pre-execution.
- **PII Masking & Transaction Sandbox**: Masks SSNs, emails, and secrets in query results and runs dry-run rollbacks safely.
- **Native Framework Wrappers**: Out-of-the-box adapters for `LangChain`, `CrewAI`, `LlamaIndex`, and `SQLAlchemy`.

---

## 📦 Installation & Supported Environments

```bash
# Project library install:
pip install dbshield-defense
# Or launch the Node MCP server standalone without installing: npx -y @ritualdev-lab/dbshield --db ./app.db
```

**Minimal Config (`DBShieldGuard`):** `guard = DBShieldGuard(safety_tier="BALANCED", max_mutation_rows=50)` (env: `DBSHIELD_SAFETY_TIER=STRICT`).

- **Supported Python Versions**: Python `>= 3.9` (`py.typed` PEP 561 typed package).
- **Platform Notes**: Pure-Python AST guard (`DBShieldGuard`), PII redactor, and framework adapters run across Linux, macOS, and Windows; database connectivity requires your chosen database driver (`sqlite3` stdlib or optional `sqlalchemy` / `langchain` / `crewai` / `llamaindex` extras).
- **Canonical Source, Security & Changelog**: [GitHub Repository](https://github.com/RitualDev-Lab/DBShield/tree/main/sdks/python) · [Security Policy](https://github.com/RitualDev-Lab/DBShield/blob/main/SECURITY.md) · [Threat Model](https://github.com/RitualDev-Lab/DBShield/blob/main/THREAT_MODEL.md) · [Changelog](https://github.com/RitualDev-Lab/DBShield/blob/main/CHANGELOG.md)

*(In Python code, import via `import dbshield` or `from dbshield import DBShieldGuard`)*

---

## ⚡ Quickstart

### 1. Standalone Query Guardrail
Validate raw SQL queries before execution without any external server dependencies:

```python
from dbshield import DBShieldGuard

guard = DBShieldGuard(safety_tier="BALANCED")

# 1. Blocks dangerous tautology mutations
result = guard.validate_query("DELETE FROM users WHERE 1=1;")
if not result.allowed:
    print(f"Blocked: {result.violations[0].message}")
    # Output: Blocked: Unconstrained mutation: WHERE clause contains tautology '1=1'

# 2. Blocks destructive DDL drops
result = guard.validate_query("DROP TABLE accounts;")
assert not result.allowed

# 3. Allows safe targeted queries
result = guard.validate_query("SELECT id, name FROM users WHERE id = 42;")
assert result.allowed
```

---

### 2. Automatic SQLAlchemy Middleware
Hook DBShield directly into your SQLAlchemy engine to protect against rogue agent mutations:

```python
from sqlalchemy import create_engine
from dbshield.middleware import attach_dbshield

engine = create_engine("sqlite:///production.db")
attach_dbshield(engine, safety_tier="BALANCED")

# Any agent query executed through this engine is automatically validated!
with engine.connect() as conn:
    conn.execute("SELECT * FROM users WHERE id = 1;") # Safe
    conn.execute("DELETE FROM users;") # Raises DBShieldSecurityViolation!
```

---

### 3. In-Flight Pattern-Based PII Masking
Redact recognized SSNs, Luhn-validated credit cards, emails, and secret tokens from tabular results before feeding into LLM context:

```python
from dbshield.pii import PiiRedactor

redactor = PiiRedactor()

rows = [
    {"id": 1, "email": "alice@example.com", "ssn": "123-45-6789", "token": "sk-proj-xyz"}
]

clean_rows = redactor.redact_rows(rows)
print(clean_rows)
# Output: [{'id': 1, 'email': 'a***e@e****e.com', 'ssn': '[REDACTED:SSN:39a1]', 'token': '[REDACTED:SECRET:9b1a]'}]
```

---

### 4. LangChain Integration
```python
from langchain_community.utilities import SQLDatabase
from dbshield.integrations.langchain import DBShieldSQLDatabase

db = SQLDatabase.from_uri("sqlite:///app.db")
safe_db = DBShieldSQLDatabase(db, safety_tier="BALANCED")

# Executes safely with AST guardrails and PII masking
res = safe_db.run("SELECT * FROM users LIMIT 5;")
```

---

### 5. CrewAI Database Tool
```python
from dbshield.integrations.crewai import DBShieldDatabaseTool

tool = DBShieldDatabaseTool(database_url="sqlite:///company.db")
# Pass 'tool' to your CrewAI agent
```

---

## ⚙️ Configuration

Control safety policy tiers (`STRICT`, `BALANCED`, `AUDIT_ONLY`) and air-gapped local enforcement:

```bash
export DBSHIELD_AIR_GAPPED=1
export DBSHIELD_TIER=STRICT
```

## ⚖️ Comparison with Alternatives

| Capability | `dbshield-defense` | Regex SQL Filters | Read-Only DB Roles |
| :--- | :---: | :---: | :---: |
| **AST tautology (`WHERE 1=1`) & DDL blocking** | ✅ Full AST check | ❌ Easily bypassed | ⚠️ Blocks safe writes too |
| **Result-row PII masking before LLM context** | ✅ Built-in | ❌ None | ❌ None |
| **LangChain / CrewAI / SQLAlchemy hooks** | ✅ Native | ❌ Manual | ❌ N/A |

---

## 🛡️ Threat Model, Boundaries & Regulatory Alignment

- **Inspected Inputs**: SQL strings validated by `DBShieldGuard` / `attach_dbshield` and tabular result rows passed through `PiiRedactor`.
- **Local vs. Egress**: Validation and masking execute strictly in-process with zero built-in outbound telemetry. `DBShieldClient` only opens TCP/IPC sockets to your configured DBShield proxy/server endpoint.
- **Retention**: In-memory evaluation results only unless your application logs `EvaluationResult` records or connects to an upstream DBShield daemon ledger.
- **Out of Scope**: Queries bypassing `DBShieldGuard` / `attach_dbshield` wrappers, direct driver calls outside SQLAlchemy hooks, custom non-standard SQL dialects not parsed by the AST validator, and organizational SOC 2/DPDP/GDPR audits (the SDK provides technical controls to support compliance programs, not legal certification).

See full documentation in [`SECURITY.md`](https://github.com/RitualDev-Lab/DBShield/blob/main/SECURITY.md) and [`THREAT_MODEL.md`](https://github.com/RitualDev-Lab/DBShield/blob/main/THREAT_MODEL.md).

## 📄 License
MIT © [RitualDev Lab](https://github.com/RitualDev-Lab/DBShield/blob/main/LICENSE)
