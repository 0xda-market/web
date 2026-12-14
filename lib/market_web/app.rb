# frozen_string_literal: true

require "json"
require "rack"
require "securerandom"
require "uri"
require_relative "ais"
require_relative "core"
require_relative "sealed"
require_relative "webapp_core"

module MarketWeb
  # The browser host of 0xda-market at market.nilx.one. It owns only what a
  # browser needs beyond webapp-core: the AIS sign-in, the session cookie and
  # the page that mounts webapp-core. Catalog and checkout stay in webapp-core.
  class App
    AUTH_COOKIE = "__Host-market_auth"
    SESSION_COOKIE = "__Host-market_session"
    AUTH_TTL = 600
    SESSION_TTL = 30 * 24 * 3600
    CALLBACK_PATH = "/auth/aiaiaiai/callback"
    # Under /auth/, which the ingress keeps on this host; /api/ belongs to Core.
    SESSION_PATH = "/auth/session"
    PUBLIC = File.expand_path("../../public", __dir__)
    SECURITY = {
      "content-security-policy" => "default-src 'none'; script-src 'self'; style-src 'self'; " \
                                   "img-src 'self' data:; connect-src 'self'; base-uri 'none'; " \
                                   "form-action 'self'; frame-ancestors 'none'",
      "referrer-policy" => "no-referrer",
      "x-content-type-options" => "nosniff"
    }.freeze

    def initialize(public_url:, market_api_token:, ais:, core:, webapp_core: WebappCore.new,
                   revision: "unknown", clock: -> { Time.now })
      @public_url = public_url.to_s.chomp("/")
      @ais = ais
      @core = core
      @webapp_core = webapp_core
      @revision = revision
      @clock = clock
      @auth = Sealed.new(Sealed.derive(market_api_token, "auth"), "auth")
      @session = Sealed.new(Sealed.derive(market_api_token, "session"), "session")
      @files = Rack::Files.new(PUBLIC, { "cache-control" => "no-cache" })
    end

    def call(env)
      request = Rack::Request.new(env)
      case [request.request_method, request.path_info]
      in ["GET", "/health"] then json(200, status: "ok", revision: @revision)
      in ["GET", "/auth/aiaiaiai/start"] then start(request)
      in ["GET", CALLBACK_PATH] then callback(request)
      in ["POST", "/auth/logout"] then logout(request)
      in ["GET", SESSION_PATH] then session(request)
      in ["GET", path] if (asset = @webapp_core.match(path)) then @webapp_core.call(asset)
      in ["GET", "/" | "/index.html" | "/app.js" | "/app.css"] then page(env, request.path_info)
      else json(404, status: "error", error: "not_found")
      end
    end

    private

    def redirect_uri = "#{@public_url}#{CALLBACK_PATH}"

    # A one-time sign-in request: state, nonce and PKCE live only in a short
    # sealed cookie bound to this browser.
    def start(request)
      transaction = { "state" => token, "nonce" => token, "verifier" => token,
                      "return" => safe_return(request.params["return"]) }
      location = @ais.authorization_url(redirect_uri: redirect_uri, state: transaction["state"],
                                        nonce: transaction["nonce"], verifier: transaction["verifier"])
      response = see_other(location)
      set_cookie(response, AUTH_COOKIE, @auth.seal(transaction, expires_at: now + AUTH_TTL), AUTH_TTL)
      response
    end

    def callback(request)
      transaction = @auth.open(request.cookies[AUTH_COOKIE], now: @clock.call)
      state = request.params["state"].to_s
      unless transaction && !state.empty? && OpenSSL.secure_compare(state, transaction["state"])
        return failed("expired")
      end
      return failed("declined", transaction) if request.params["error"]

      claims = @ais.exchange(code: request.params["code"].to_s, redirect_uri: redirect_uri,
                             verifier: transaction["verifier"], nonce: transaction["nonce"])
      user = @core.authenticate(claims)
      return failed("unavailable", transaction) unless user["status"] == "active"

      response = see_other(transaction["return"])
      clear_cookie(response, AUTH_COOKIE)
      session = { "user" => user["id"], "role" => user["role"], "pub_dress" => claims["pub_dress"] }
      set_cookie(response, SESSION_COOKIE, @session.seal(session, expires_at: now + SESSION_TTL), SESSION_TTL)
      response
    rescue AIS::Error, Core::Error => error
      warn "Sign-in failed (#{error.class}: #{error.message})"
      failed("unavailable", transaction)
    end

    def failed(reason, transaction = nil)
      response = see_other("/?sign_in=#{reason}")
      clear_cookie(response, AUTH_COOKIE) if transaction || reason == "expired"
      response
    end

    def logout(request)
      return json(403, status: "error", error: "cross_site") unless same_origin?(request)

      response = see_other("/")
      clear_cookie(response, SESSION_COOKIE)
      response
    end

    def session(request)
      document = @session.open(request.cookies[SESSION_COOKIE], now: @clock.call)
      return json(401, status: "error", error: "signed_out") unless document

      json(200, status: "ok", data: { type: "session", id: document["user"],
                                      attributes: { role: document["role"], pub_dress: document["pub_dress"] } })
    end

    def page(env, path)
      path = "/index.html" if path == "/"
      status, headers, body = @files.call(env.merge("PATH_INFO" => path))
      [status, headers.merge(SECURITY), body]
    end

    # Only a path on this host: never another origin, never "//host". URL parsers
    # drop tabs and newlines, so "/\t/host" would become "//host": no control characters.
    def safe_return(value)
      value = value.to_s
      local = value.start_with?("/") && !value.start_with?("//") && !value.include?("\\")
      local && value.length <= 512 && !value.match?(/[\x00-\x1f\x7f]/) ? value : "/"
    end

    def same_origin?(request)
      origin = request.get_header("HTTP_ORIGIN")
      origin.nil? || origin == URI(@public_url).then { |uri| "#{uri.scheme}://#{uri.host}#{port(uri)}" }
    end

    def port(uri) = uri.port == uri.default_port ? "" : ":#{uri.port}"

    def token = SecureRandom.urlsafe_base64(32)

    def now = @clock.call.to_i

    def see_other(location)
      [303, { "location" => location, "cache-control" => "no-store" }.merge(SECURITY), []]
    end

    def json(status, document)
      [status, { "content-type" => "application/json", "cache-control" => "no-store" }.merge(SECURITY),
       [JSON.generate(document)]]
    end

    def set_cookie(response, name, value, max_age)
      Rack::Utils.set_cookie_header!(response[1], name,
                                     { value: value, path: "/", secure: true, httponly: true,
                                       same_site: :lax, max_age: max_age })
    end

    def clear_cookie(response, name)
      Rack::Utils.set_cookie_header!(response[1], name,
                                     { value: "", path: "/", secure: true, httponly: true,
                                       same_site: :lax, max_age: 0, expires: Time.at(0) })
    end
  end
end
