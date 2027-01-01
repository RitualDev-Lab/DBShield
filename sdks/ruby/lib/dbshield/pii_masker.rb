# frozen_string_literal: true

require "digest"

module DBShield
  # Dynamic zero-leak PII & credential masking helper for SQL logs and tabular query results.
  class PiiMasker
    SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/.freeze
    EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.freeze
    PHONE_PATTERN = /\b(?:\+?1[-. ]?)?\(?[0-9]{3}\)?[-. ]?[0-9]{3}[-. ]?[0-9]{4}\b/.freeze
    CC_PATTERN = /\b(?:\d[ -]*?){13,19}\b/.freeze
    SECRET_PATTERN = /\b(?:sk-[a-zA-Z0-9_\-]{20,}|ghp_[a-zA-Z0-9]{30,}|AKIA[0-9A-Z]{16}|ey[A-Za-z0-9_\-]{20,}\.ey[A-Za-z0-9_\-]{20,})\b/.freeze

    CREDENTIAL_COLS = %w[password passwd token secret hash jwt api_key private_key].freeze
    EMAIL_COLS = %w[email e_mail contact_email].freeze
    PHONE_COLS = %w[phone mobile cell tel contact_phone].freeze
    SSN_COLS = %w[ssn social_security social_sec].freeze
    CC_COLS = %w[credit_card card_number card_num cc_num].freeze

    def initialize(salt: "dbshield-salt")
      @salt = salt
    end

    def luhn_valid?(card_number)
      digits = card_number.to_s.scan(/\d/).map(&:to_i)
      return false if digits.length < 13 || digits.length > 19

      checksum = 0
      digits.reverse.each_with_index do |digit, idx|
        if idx.odd?
          doubled = digit * 2
          checksum += doubled > 9 ? doubled - 9 : doubled
        else
          checksum += digit
        end
      end
      (checksum % 10).zero?
    end

    def redact_text(text)
      return text if text.nil? || text.empty?

      out = text.dup
      out.gsub!(SECRET_PATTERN) { |m| "[REDACTED:SECRET:#{short_hash(m)}]" }
      out.gsub!(SSN_PATTERN) { |m| "[REDACTED:SSN:#{short_hash(m)}]" }
      out.gsub!(CC_PATTERN) do |m|
        digits = m.gsub(/\D/, "")
        luhn_valid?(digits) ? "[REDACTED:CC:#{short_hash(digits)}]" : m
      end
      out.gsub!(EMAIL_PATTERN) { |m| mask_email(m) }
      out.gsub!(PHONE_PATTERN) { |m| "[REDACTED:PHONE:#{short_hash(m)}]" }
      out
    end

    def redact_record(record)
      return record unless record.is_a?(Hash)

      record.each_with_object({}) do |(key, value), out|
        k = key.to_s.downcase
        if value.is_a?(String)
          out[key] =
            if CREDENTIAL_COLS.any? { |c| k.include?(c) }
              "[REDACTED:CREDENTIAL:#{short_hash(value)}]"
            elsif SSN_COLS.any? { |c| k.include?(c) }
              "[REDACTED:SSN:#{short_hash(value)}]"
            elsif CC_COLS.any? { |c| k.include?(c) }
              "[REDACTED:CC:#{short_hash(value)}]"
            elsif EMAIL_COLS.any? { |c| k.include?(c) }
              value.include?("@") ? mask_email(value) : "[REDACTED:EMAIL:#{short_hash(value)}]"
            elsif PHONE_COLS.any? { |c| k.include?(c) }
              "[REDACTED:PHONE:#{short_hash(value)}]"
            else
              redact_text(value)
            end
        elsif value.is_a?(Hash)
          out[key] = redact_record(value)
        else
          out[key] = value
        end
      end
    end

    def redact_rows(rows)
      Array(rows).map { |row| redact_record(row) }
    end

    private

    def short_hash(val)
      Digest::SHA256.hexdigest("#{@salt}:#{val}")[0, 6]
    end

    def mask_email(email)
      local, domain = email.split("@", 2)
      return "[REDACTED:EMAIL]" unless local && domain

      masked_local = local.length > 1 ? "#{local[0]}***#{local[-1]}" : "#{local[0]}***"
      dom_parts = domain.split(".")
      head = dom_parts[0]
      masked_head = head.length > 1 ? "#{head[0]}****#{head[-1]}" : "#{head}****"
      rest = dom_parts.drop(1).join(".")
      rest.empty? ? "#{masked_local}@#{masked_head}" : "#{masked_local}@#{masked_head}.#{rest}"
    end
  end
end
