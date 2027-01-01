# frozen_string_literal: true

require_relative "dbshield/version"
require_relative "dbshield/guard"
require_relative "dbshield/pii_masker"
require_relative "dbshield/proxy_config"

module DBShield
  class << self
    def validate_query(sql, **options)
      Guard.new(**options).validate_query(sql)
    end

    def validate!(sql, **options)
      Guard.new(**options).validate!(sql)
    end

    def redact_text(text, salt: "dbshield-salt")
      PiiMasker.new(salt: salt).redact_text(text)
    end

    def redact_record(record, salt: "dbshield-salt")
      PiiMasker.new(salt: salt).redact_record(record)
    end
  end
end
