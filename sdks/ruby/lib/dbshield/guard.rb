# frozen_string_literal: true

require "set"

module DBShield
  Violation = Struct.new(:code, :message, :severity, keyword_init: true)

  EvaluationResult = Struct.new(
    :allowed,
    :risk_level,
    :risk_score,
    :operation,
    :target_tables,
    :violations,
    :warnings,
    :requires_dry_run,
    keyword_init: true
  ) do
    def allowed?
      !allowed.nil? && allowed != false
    end

    def requires_dry_run?
      !requires_dry_run.nil? && requires_dry_run != false
    end
  end

  class SecurityViolation < StandardError
    attr_reader :violations

    def initialize(message, violations = [])
      super(message)
      @violations = violations
    end
  end

  # In-process SQL AST safety guardrail blocking destructive DDL, unconstrained bulk mutations,
  # tautology bypasses (WHERE 1=1), migration lock hazards, and sensitive tables.
  class Guard
    DEFAULT_BLOCKED_TABLES = %w[credentials internal_audit admin_tokens api_keys].freeze

    attr_reader :safety_tier, :max_rows_per_mutation, :allow_destructive_ddl, :blocked_tables

    def initialize(
      safety_tier: "BALANCED",
      max_rows_per_mutation: 50,
      allow_destructive_ddl: false,
      blocked_tables: DEFAULT_BLOCKED_TABLES
    )
      @safety_tier = safety_tier.to_s.upcase
      @max_rows_per_mutation = max_rows_per_mutation
      @allow_destructive_ddl = allow_destructive_ddl
      @blocked_tables = Set.new(Array(blocked_tables).map { |t| t.to_s.downcase })
    end

    def strip_comments(sql)
      cleaned = sql.to_s.gsub(/(--[^\r\n]*|#[^\r\n]*)/, " ")
      cleaned.gsub(%r{/\*.*?\*/}m, " ").strip
    end

    def validate_query(sql)
      stripped = strip_comments(sql)
      if stripped.empty?
        return EvaluationResult.new(
          allowed: false,
          risk_level: "BLOCKED",
          risk_score: 60,
          operation: "EMPTY",
          target_tables: [],
          violations: [Violation.new(code: "EMPTY_QUERY", message: "Query is empty or contains only comments.", severity: "BLOCKED")],
          warnings: [],
          requires_dry_run: false
        )
      end

      statements = stripped.split(";").map(&:strip).reject(&:empty?)
      if statements.length > 1 && @safety_tier != "PERMISSIVE"
        statements.each do |stmt|
          res = evaluate_single(stmt)
          next if res.allowed?

          res.violations.unshift(
            Violation.new(
              code: "MULTI_STATEMENT_HAZARD",
              message: "Multi-statement execution contains prohibited operation.",
              severity: "BLOCKED"
            )
          )
          return res
        end
      end

      evaluate_single(statements.first || stripped)
    end

    def validate!(sql)
      res = validate_query(sql)
      raise SecurityViolation.new(res.violations.map(&:message).join("; "), res.violations) unless res.allowed?

      res
    end

    private

    def evaluate_single(sql)
      violations = []
      warnings = []
      requires_dry_run = false
      upper = sql.upcase.strip
      first_word = upper.split(/\s+/).first.to_s

      operation, risk_score =
        case first_word
        when "SELECT" then ["SELECT", 5]
        when "INSERT"
          requires_dry_run = true if @safety_tier == "STRICT"
          ["INSERT", 25]
        when "UPDATE" then ["UPDATE", 35]
        when "DELETE" then ["DELETE", 45]
        when "DROP" then ["DDL_DROP", 95]
        when "TRUNCATE" then ["DDL_TRUNCATE", 95]
        when "ALTER" then ["DDL_ALTER", 50]
        when "CREATE" then ["DDL_CREATE", 20]
        else ["UNKNOWN", 15]
        end

      tables = extract_tables(sql)
      tables.each do |tbl|
        next unless @blocked_tables.include?(tbl.downcase)

        violations << Violation.new(
          code: "VIRTUAL_SCHEMA_RBAC_BLOCKED",
          message: "Access to sensitive table '#{tbl}' is prohibited by Virtual Schema RBAC.",
          severity: "CRITICAL"
        )
      end

      if %w[DDL_DROP DDL_TRUNCATE].include?(operation)
        if @allow_destructive_ddl
          warnings << "Executing destructive DDL '#{operation}' under explicit override."
        else
          violations << Violation.new(
            code: "DESTRUCTIVE_DDL_PROHIBITED",
            message: "Destructive DDL '#{operation}' on table(s) [#{tables.join(', ')}] is blocked.",
            severity: "CRITICAL"
          )
        end
      end

      if operation == "DDL_ALTER" && /\bDROP\s+COLUMN\b/.match?(upper) && !@allow_destructive_ddl
        violations << Violation.new(
          code: "DESTRUCTIVE_ALTER_PROHIBITED",
          message: "Irreversible column drop on table(s) [#{tables.join(', ')}] is prohibited.",
          severity: "CRITICAL"
        )
      end

      if operation == "DDL_ALTER" && /\bADD\s+COLUMN\b/.match?(upper) && /\bNOT\s+NULL\b/.match?(upper) && !/\bDEFAULT\b/.match?(upper)
        violations << Violation.new(
          code: "LOCK_HAZARD_NOT_NULL_NO_DEFAULT",
          message: "Adding NOT NULL column without DEFAULT requires an exclusive table rewrite lock.",
          severity: "BLOCKED"
        )
      end

      if %w[UPDATE DELETE].include?(operation)
        where_match = /\bWHERE\b(.*)/im.match(sql)
        if !where_match || where_match[1].strip.empty?
          violations << Violation.new(
            code: "UNCONSTRAINED_MUTATION",
            message: "Blocked by DBShield: Unconstrained #{operation} without WHERE clause.",
            severity: "CRITICAL"
          )
        else
          tautology = detect_tautology(where_match[1].strip)
          if tautology
            violations << Violation.new(
              code: "TAUTOLOGY_DETECTED",
              message: "Unconstrained #{operation} mutation: WHERE clause contains tautology '#{tautology}' matching all rows.",
              severity: "CRITICAL"
            )
          elsif @safety_tier == "STRICT"
            requires_dry_run = true
            risk_score = 45
          elsif @safety_tier == "BALANCED"
            risk_score = 30
          end
        end
      end

      allowed = violations.empty?
      if !allowed
        risk_score = [risk_score, 85].max
        risk_level = violations.any? { |v| v.severity == "CRITICAL" } ? "CRITICAL" : "BLOCKED"
      elsif !warnings.empty? || requires_dry_run
        risk_level = "CAUTION"
      else
        risk_level = "SAFE"
      end

      EvaluationResult.new(
        allowed: allowed,
        risk_level: risk_level,
        risk_score: risk_score,
        operation: operation,
        target_tables: tables,
        violations: violations,
        warnings: warnings,
        requires_dry_run: requires_dry_run
      )
    end

    def extract_tables(sql)
      tables = []
      sql.scan(/\b(?:FROM|INTO|UPDATE|TABLE|JOIN)\s+["`\[]?([a-zA-Z_][a-zA-Z0-9_.]*)["`\]]?/i) do |match|
        name = match[0].to_s.split(".").last
        tables << name if name && !tables.include?(name)
      end
      tables
    end

    def detect_tautology(where_clause)
      return "1=1" if /\b(\d+)\s*=\s*\1\b/.match?(where_clause)
      return "'x'='x'" if /'([^']+)'\s*=\s*'\1'/.match?(where_clause)
      return "OR TRUE" if /\bOR\s+TRUE\b/i.match?(where_clause)

      nil
    end
  end
end
