# frozen_string_literal: true

require_relative "lib/market_web/app"

$stdout.sync = true
$stderr.sync = true

token = ENV.fetch("MARKET_API_TOKEN")
run MarketWeb::App.new(
  public_url: ENV.fetch("PUBLIC_URL", "https://market.nilx.one"),
  market_api_token: token,
  ais: MarketWeb::AIS.new,
  core: MarketWeb::Core.new(base_url: ENV.fetch("MARKET_API_URL"), token: token),
  revision: ENV.fetch("RELEASE_SHA", "unknown")
)
