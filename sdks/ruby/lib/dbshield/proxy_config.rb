# frozen_string_literal: true

require "json"
require "open3"
require "uri"
require_relative "version"

module DBShield
  # Helper generating safe DBShield wire-proxy URLs and ActiveRecord / PG / MySQL configs.
  module ProxyConfig
    DEFAULT_PG_PROXY_PORT = 5433
    DEFAULT_MYSQL_PROXY_PORT = 3307

    module_function

    # Rewrites a PostgreSQL or MySQL connection URL to route through the local DBShield wire proxy.
    def proxy_url(upstream_url, proxy_host: "127.0.0.1", proxy_port: nil)
      uri = URI.parse(upstream_url.to_s)
      default_port = uri.scheme.to_s.start_with?("mysql") ? DEFAULT_MYSQL_PROXY_PORT : DEFAULT_PG_PROXY_PORT
      resolved_port = (proxy_port || default_port).to_i
      userinfo = uri.userinfo
      authority = userinfo && !userinfo.empty? ? "#{userinfo}@#{proxy_host}:#{resolved_port}" : "#{proxy_host}:#{resolved_port}"
      path_and_query = uri.path.to_s
      path_and_query += "?#{uri.query}" if uri.query
      path_and_query += "##{uri.fragment}" if uri.fragment
      "#{uri.scheme}://#{authority}#{path_and_query}"
    end

    # Rewrites a Rails ActiveRecord / database.yml configuration hash to point at the DBShield proxy.
    def activerecord_config(config = nil, proxy_host: "127.0.0.1", proxy_port: nil, **kwargs)
      cfg = config.is_a?(Hash) ? config : kwargs
      return {} if cfg.empty?

      string_keys = cfg.keys.any? { |k| k.is_a?(String) }
      adapter = (cfg[:adapter] || cfg["adapter"] || "postgresql").to_s.downcase
      resolved_port = (proxy_port || (adapter.include?("mysql") || adapter == "trilogy" ? DEFAULT_MYSQL_PROXY_PORT : DEFAULT_PG_PROXY_PORT)).to_i

      cloned = cfg.transform_keys(&:to_sym)
      cloned[:host] = proxy_host
      cloned[:port] = resolved_port
      if cloned[:url]
        cloned[:url] = proxy_url(cloned[:url], proxy_host: proxy_host, proxy_port: resolved_port)
      end

      string_keys ? cloned.transform_keys(&:to_s) : cloned
    end

    # Returns connection parameters formatted for the `pg` gem (`PG.connect(DBShield::ProxyConfig.pg_params(...))`).
    def pg_params(dbname:, user: nil, password: nil, proxy_host: "127.0.0.1", proxy_port: DEFAULT_PG_PROXY_PORT)
      params = { host: proxy_host, port: proxy_port.to_i, dbname: dbname }
      params[:user] = user if user
      params[:password] = password if password
      params
    end

    # Returns connection parameters formatted for `mysql2` / `trilogy`.
    def mysql_params(database:, username: nil, password: nil, proxy_host: "127.0.0.1", proxy_port: DEFAULT_MYSQL_PROXY_PORT)
      params = { host: proxy_host, port: proxy_port.to_i, database: database }
      params[:username] = username if username
      params[:password] = password if password
      params
    end
  end

  # CLI bridge wrapping `@ritualdev-lab/dbshield` commands for Ruby scripts and Rake tasks.
  class CliBridge
    attr_reader :binary

    def initialize(binary: nil, runner: nil)
      @binary = binary
      @runner = runner || method(:default_runner)
    end

    def executable
      return [@binary] if @binary

      if command_on_path?("dbshield")
        ["dbshield"]
      else
        ["npx", "-y", "@ritualdev-lab/dbshield"]
      end
    end

    def proxy_command(port: 5433, upstream_host: "127.0.0.1", upstream_port: 5432, tier: "BALANCED")
      executable + [
        "proxy",
        "--port", port.to_s,
        "--upstream-host", upstream_host.to_s,
        "--upstream-port", upstream_port.to_s,
        "--tier", tier.to_s.upcase
      ]
    end

    def protect(no_delete: true, no_drop: true, read_only: false)
      args = ["protect"]
      args << "--no-delete" if no_delete
      args << "--no-drop" if no_drop
      args << "--read-only" if read_only
      run_cli(*args)
    end

    def audit(path = ".", json: true)
      args = ["audit", path.to_s]
      args << "--json" if json
      run_cli(*args)
    end

    def status(air_gapped: true)
      args = ["status"]
      args << "--air-gapped" if air_gapped
      run_cli(*args)
    end

    def run_cli(*args)
      cmd = executable + args.map(&:to_s)
      stdout, stderr, exit_code = @runner.call(cmd)
      {
        ok: exit_code.to_i.zero?,
        exit_code: exit_code.to_i,
        command: cmd,
        stdout: stdout.to_s,
        stderr: stderr.to_s
      }
    end

    private

    def command_on_path?(name)
      ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).any? do |dir|
        File.executable?(File.join(dir, name)) ||
          File.executable?(File.join(dir, "#{name}.cmd"))
      end
    end

    def default_runner(cmd)
      stdout, stderr, status = Open3.capture3(*cmd)
      [stdout, stderr, status.exitstatus]
    end
  end
end
