# frozen_string_literal: true

require "net/http"

module MarketWeb
  # Serves the reviewed webapp-core modules from its private production
  # service (infra `market-webapp-production`), exactly as the Telegram Mini
  # App does: one revision manifest, then immutable per-revision modules.
  class WebappCore
    ORIGIN_HOST = "market-webapp-production"
    ORIGIN_PORT = 1927
    ASSET = %r{\A/core/(?<asset>revision\.txt|[0-9a-f]{40}/[a-z][a-z0-9-]*\.js)\z}

    def initialize(fetch: nil)
      @fetch = fetch || method(:default_fetch)
    end

    def match(path) = ASSET.match(path)&.[](:asset)

    def call(asset)
      status, body = @fetch.call("/#{asset}")
      return [404, plain, ["not found\n"]] if status == 404
      return unavailable unless status == 200

      manifest = asset == "revision.txt"
      [200, {
        "content-type" => manifest ? "text/plain; charset=utf-8" : "application/javascript; charset=utf-8",
        "cache-control" => manifest ? "no-store" : "public, max-age=31536000, immutable",
        "x-content-type-options" => "nosniff"
      }, [body]]
    rescue IOError, SocketError, SystemCallError, Net::OpenTimeout, Net::ReadTimeout
      unavailable
    end

    private

    def plain = { "content-type" => "text/plain; charset=utf-8", "cache-control" => "no-store" }

    def unavailable = [503, plain, ["webapp-core unavailable\n"]]

    def default_fetch(path)
      http = Net::HTTP.new(ORIGIN_HOST, ORIGIN_PORT)
      http.open_timeout = 2
      http.read_timeout = 3
      http.max_retries = 0
      response = http.get(path)
      [response.code.to_i, response.body.to_s]
    end
  end
end
