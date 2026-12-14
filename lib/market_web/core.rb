# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

module MarketWeb
  # The market core (0xda-market/core): turns a verified AIS person into the
  # stable market user through the generic external-identity endpoint.
  class Core
    PROVIDER = "aiaiaiai"

    class Error < StandardError; end

    def initialize(base_url:, token:, http: nil)
      raise ArgumentError, "MARKET_API_URL is required" if base_url.to_s.empty?
      raise ArgumentError, "MARKET_API_TOKEN is required" if token.to_s.empty?

      @base = URI(base_url.to_s.chomp("/") + "/")
      @token = token
      @http = http || method(:default_http)
    end

    # { "id" => market user id, "role" => ..., "status" => ... }
    def authenticate(claims)
      data = { "provider" => PROVIDER, "provider_user_id" => claims.fetch("sub"),
               "provider_data" => claims.slice("pub_dress") }
      status, body = @http.call(URI.join(@base, "v1/auth/external"), JSON.generate(data), @token)
      raise Error, "core refused the sign-in (#{status})" unless [200, 201].include?(status)

      user = JSON.parse(body).fetch("data")
      id = user.fetch("id")
      raise Error, "core answered without a user id" unless id.is_a?(String) && !id.strip.empty?

      { "id" => id, "role" => user.dig("attributes", "role"),
        "status" => user.dig("attributes", "status") }
    rescue JSON::ParserError, KeyError, TypeError, NoMethodError
      raise Error, "core answered an unexpected document"
    end

    private

    def default_http(uri, body, token)
      Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 3, read_timeout: 5) do |http|
        request = Net::HTTP::Post.new(uri)
        request["authorization"] = "Bearer #{token}"
        request["content-type"] = "application/json"
        request.body = body
        response = http.request(request)
        [response.code.to_i, response.body.to_s]
      end
    rescue IOError, SocketError, SystemCallError, Net::OpenTimeout, Net::ReadTimeout, OpenSSL::SSL::SSLError => error
      raise Error, "core unreachable (#{error.class})"
    end
  end
end
