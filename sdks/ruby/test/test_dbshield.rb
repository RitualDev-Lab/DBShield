# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/dbshield"

class DBShieldRubySdkTest < Minitest::Test
  def test_guard_blocks_destructive_sql_and_tautologies
    guard = DBShield::Guard.new(safety_tier: "BALANCED")

    safe = guard.validate_query("SELECT id, email FROM users WHERE id = 42;")
    assert safe.allowed?
    assert_equal "SAFE", safe.risk_level

    drop_res = guard.validate_query("DROP TABLE users;")
    refute drop_res.allowed?
    assert_equal "CRITICAL", drop_res.risk_level
    assert_equal "DESTRUCTIVE_DDL_PROHIBITED", drop_res.violations.first.code

    unconstrained = guard.validate_query("DELETE FROM orders;")
    refute unconstrained.allowed?
    assert_equal "UNCONSTRAINED_MUTATION", unconstrained.violations.first.code

    tautology = guard.validate_query("DELETE FROM orders WHERE 1=1;")
    refute tautology.allowed?
    assert_equal "TAUTOLOGY_DETECTED", tautology.violations.first.code

    smuggled = guard.validate_query("SELECT 1; TRUNCATE TABLE orders;")
    refute smuggled.allowed?
    assert_equal "MULTI_STATEMENT_HAZARD", smuggled.violations.first.code

    rbac = guard.validate_query("SELECT * FROM api_keys;")
    refute rbac.allowed?
    assert_equal "VIRTUAL_SCHEMA_RBAC_BLOCKED", rbac.violations.first.code

    assert_raises(DBShield::SecurityViolation) do
      guard.validate!("DROP TABLE orders;")
    end
  end

  def test_guard_flags_migration_lock_hazard_with_comment_stripping
    guard = DBShield::Guard.new
    res = guard.validate_query("-- safe migration?\nALTER TABLE users ADD COLUMN org_slug TEXT NOT NULL;")
    refute res.allowed?
    assert_equal "LOCK_HAZARD_NOT_NULL_NO_DEFAULT", res.violations.first.code
  end

  def test_pii_masker_redacts_records_and_text
    masker = DBShield::PiiMasker.new(salt: "test-salt")

    text = "User alice@acme-corp.com (SSN 123-45-6789) hit key sk-proj-1234567890abcdefghijklmnop"
    masked_text = masker.redact_text(text)
    refute_includes masked_text, "alice@acme-corp.com"
    refute_includes masked_text, "123-45-6789"
    refute_includes masked_text, "sk-proj-"
    assert_includes masked_text, "[REDACTED:SSN:"
    assert_includes masked_text, "[REDACTED:SECRET:"

    rec = masker.redact_record(
      "id" => 1,
      "email" => "ceo@acme.io",
      "password" => "hunter2",
      "ssn" => "999-88-7777"
    )
    assert_equal 1, rec["id"]
    refute_equal "ceo@acme.io", rec["email"]
    assert_includes rec["password"], "[REDACTED:CREDENTIAL:"
    assert_includes rec["ssn"], "[REDACTED:SSN:"
  end

  def test_proxy_config_rewrites_urls_and_activerecord_configs
    pg_url = DBShield::ProxyConfig.proxy_url("postgres://app:secret@prod.internal:5432/appdb")
    assert_equal "postgres://app:secret@127.0.0.1:5433/appdb", pg_url

    mysql_url = DBShield::ProxyConfig.proxy_url("mysql2://app:secret@prod.internal:3306/appdb")
    assert_equal "mysql2://app:secret@127.0.0.1:3307/appdb", mysql_url

    ar_pg = DBShield::ProxyConfig.activerecord_config(adapter: "postgresql", host: "db.prod", port: 5432, database: "app")
    assert_equal "127.0.0.1", ar_pg[:host]
    assert_equal 5433, ar_pg[:port]

    ar_mysql = DBShield::ProxyConfig.activerecord_config("adapter" => "mysql2", "host" => "db.prod", "port" => 3306, "database" => "app")
    assert_equal "127.0.0.1", ar_mysql["host"]
    assert_equal 3307, ar_mysql["port"]

    params = DBShield::ProxyConfig.pg_params(dbname: "app", user: "ai_agent_safe")
    assert_equal({ host: "127.0.0.1", port: 5433, dbname: "app", user: "ai_agent_safe" }, params)
  end

  def test_cli_bridge_builds_commands_and_captures_output
    captured = nil
    bridge = DBShield::CliBridge.new(
      binary: "dbshield",
      runner: lambda do |cmd|
        captured = cmd
        ['{"violations":[]}', "", 0]
      end
    )

    proxy_cmd = bridge.proxy_command(port: 5433, upstream_host: "127.0.0.1", upstream_port: 5432, tier: "strict")
    assert_equal ["dbshield", "proxy", "--port", "5433", "--upstream-host", "127.0.0.1", "--upstream-port", "5432", "--tier", "STRICT"], proxy_cmd

    audit_res = bridge.audit("./migrations")
    assert audit_res[:ok]
    assert_equal ["dbshield", "audit", "./migrations", "--json"], captured

    protect_res = bridge.protect(no_delete: true, no_drop: true, read_only: false)
    assert protect_res[:ok]
    assert_equal ["dbshield", "protect", "--no-delete", "--no-drop"], captured
  end
end
