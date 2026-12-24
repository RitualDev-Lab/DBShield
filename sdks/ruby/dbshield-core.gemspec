# frozen_string_literal: true

require_relative "lib/dbshield/version"

Gem::Specification.new do |spec|
  spec.name = "dbshield-core"
  spec.version = DBShield::VERSION
  spec.authors = ["RitualDev Lab"]
  spec.email = ["security@ritualdev.in"]

  spec.summary = "SQL guardrail, PII masker & ActiveRecord/PG/MySQL wire-proxy SDK for Ruby."
  spec.description = <<~DESC.strip
    Official Ruby SDK for DBShield (@ritualdev-lab/dbshield). Enforces in-process SQL AST
    guardrails blocking destructive DDL (DROP, TRUNCATE), unconstrained DELETE/UPDATE, tautology
    bypasses, and sensitive table reads; redacts Luhn credit cards, SSNs, emails, and API
    credentials; and configures ActiveRecord, PG, and MySQL connections for the DBShield proxy.
  DESC
  spec.homepage = "https://ritualdev.in/dbshield/"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/RitualDev-Lab/DBShield"
  spec.metadata["changelog_uri"] = "https://github.com/RitualDev-Lab/DBShield/blob/main/CHANGELOG.md"
  spec.metadata["documentation_uri"] = "https://github.com/RitualDev-Lab/DBShield/tree/main/sdks/ruby"

  spec.files = Dir.glob("{lib}/**/*.rb") + %w[README.md LICENSE]
  spec.require_paths = ["lib"]
end
