# frozen_string_literal: true
require "cgi"

require_relative "test_helper"

class AppTest < Minitest::Test
  ISSUER = "https://auth.aiaiaiai.org"
  PUBLIC_URL = "https://market.nilx.one"
  TOKEN = "a-market-api-token-for-tests"
  NOW = Time.utc(2026, 12, 13, 12, 0, 0)

  # The issuer side of AIS: JWKS and a token endpoint that checks PKCE.
  class FakeIssuer
    attr_accessor :claims_override, :token_status, :sign_with
    attr_reader :exchanges

    def initialize
      @key = OpenSSL::PKey.generate_key("ED25519")
      @exchanges = []
      @claims_override = {}
      @token_status = 200
      @pending = {}
    end

    def authorize(url)
      query = URI.decode_www_form(URI(url).query).to_h
      code = "code-#{@pending.size}"
      @pending[code] = query
      code
    end

    def call(verb, url, form)
      return [200, JSON.generate(keys: [jwk])] if verb == :get && url == "#{ISSUER}/.well-known/jwks.json"
      raise "unexpected #{verb} #{url}" unless verb == :post && url == "#{ISSUER}/token"

      params = URI.decode_www_form(form).to_h
      @exchanges << params
      request = @pending.delete(params["code"])
      challenge = Base64.urlsafe_encode64(OpenSSL::Digest::SHA256.digest(params["code_verifier"].to_s), padding: false)
      return [400, "{}"] unless request && challenge == request["code_challenge"] && params["client_id"] == "0xda-market"
      return [token_status, "{}"] unless token_status == 200

      claims = { "iss" => ISSUER, "sub" => "pairwise-sub", "aud" => "0xda-market", "exp" => NOW.to_i + 300,
                 "iat" => NOW.to_i, "nonce" => request["nonce"], "pub_dress" => "0x0trader" }.merge(claims_override)
      [200, JSON.generate(token_type: "Bearer", id_token: jwt(claims))]
    end

    def jwt(claims)
      header = b64(JSON.generate(alg: "EdDSA", kid: "k1", typ: "JWT"))
      body = b64(JSON.generate(claims))
      key = sign_with || @key
      "#{header}.#{body}.#{b64(key.sign(nil, "#{header}.#{body}"))}"
    end

    private

    def jwk = { kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "k1", x: b64(@key.raw_public_key) }

    def b64(bytes) = Base64.urlsafe_encode64(bytes, padding: false)
  end

  class FakeCore
    attr_accessor :status, :user
    attr_reader :calls

    def initialize
      @calls = []
      @status = 201
      @user = { type: "user", id: "user-uuid", attributes: { role: "client", status: "active" } }
    end

    def user_status=(value)
      @user = user.merge(attributes: user[:attributes].merge(status: value))
    end

    def call(uri, body, token)
      @calls << [uri.to_s, JSON.parse(body), token]
      [status, JSON.generate(data: user)]
    end
  end

  def setup
    @issuer = FakeIssuer.new
    @core = FakeCore.new
    @assets = {}
    @app = MarketWeb::App.new(
      public_url: PUBLIC_URL, market_api_token: TOKEN, revision: "a" * 40, clock: -> { NOW },
      ais: MarketWeb::AIS.new(http: @issuer, clock: -> { NOW }),
      core: MarketWeb::Core.new(base_url: "http://market-api-production:1927", token: TOKEN, http: @core),
      webapp_core: MarketWeb::WebappCore.new(fetch: ->(path) { @assets.fetch(path, [404, ""]) })
    )
    @request = Rack::MockRequest.new(@app)
  end

  def cookie_of(response, name)
    Array(response.headers["set-cookie"]).join("\n")[/^#{Regexp.escape(name)}=([^;]*)/, 1]
  end

  def cookie_attributes(response, name)
    Array(response.headers["set-cookie"]).join("\n").lines.find { |line| line.start_with?("#{name}=") }
  end

  # Starts a sign-in and returns the AIS redirect and the transaction cookie.
  def start(return_to = "/")
    response = @request.get("/auth/aiaiaiai/start?return=#{CGI.escape(return_to)}")
    [response, cookie_of(response, "__Host-market_auth")]
  end

  def callback(query, cookie)
    @request.get("/auth/aiaiaiai/callback?#{query}", "HTTP_COOKIE" => "__Host-market_auth=#{cookie}")
  end

  def sign_in(return_to = "/")
    response, cookie = start(return_to)
    location = response.headers["location"]
    code = @issuer.authorize(location)
    state = URI.decode_www_form(URI(location).query).to_h["state"]
    callback("code=#{code}&state=#{state}", cookie)
  end

  def test_health_names_the_release
    response = @request.get("/health")
    assert_equal 200, response.status
    assert_equal({ "status" => "ok", "revision" => "a" * 40 }, JSON.parse(response.body))
  end

  def test_start_sends_the_browser_to_the_market_entry_with_pkce_and_a_short_sealed_cookie
    response, cookie = start("/catalog?x=1")
    assert_equal 303, response.status
    location = URI(response.headers["location"])
    assert_equal "https://auth.aiaiaiai.org/market", "#{location.scheme}://#{location.host}#{location.path}"
    query = URI.decode_www_form(location.query).to_h
    assert_equal "code", query["response_type"]
    assert_equal "https://market.nilx.one/auth/aiaiaiai/callback", query["redirect_uri"]
    assert_equal "openid pub_dress", query["scope"]
    assert_equal "S256", query["code_challenge_method"]
    refute query.key?("client_id"), "the /market entry pins the client"
    refute_includes response.headers["location"], "verifier"
    refute_nil cookie
    attributes = cookie_attributes(response, "__Host-market_auth")
    %w[path=/ secure httponly samesite=lax max-age=600].each { |flag| assert_includes attributes.downcase, flag }
    refute_includes attributes.downcase, "domain="
  end

  def test_a_completed_sign_in_becomes_a_market_session
    response = sign_in("/catalog?x=1")
    assert_equal 303, response.status, response.body
    assert_equal "/catalog?x=1", response.headers["location"]
    assert_equal [["http://market-api-production:1927/v1/auth/external",
                   { "provider" => "aiaiaiai", "provider_user_id" => "pairwise-sub",
                     "provider_data" => { "pub_dress" => "0x0trader" } }, TOKEN]], @core.calls
    assert_equal "", cookie_of(response, "__Host-market_auth"), "the one-time transaction is spent"
    session = cookie_of(response, "__Host-market_session")
    refute_empty session
    assert_includes cookie_attributes(response, "__Host-market_session").downcase, "max-age=2592000"

    me = @request.get("/auth/session", "HTTP_COOKIE" => "__Host-market_session=#{session}")
    assert_equal 200, me.status
    assert_equal({ "type" => "session", "id" => "user-uuid",
                   "attributes" => { "role" => "client", "pub_dress" => "0x0trader" } },
                 JSON.parse(me.body)["data"])
  end

  def test_a_callback_without_its_own_transaction_never_reaches_the_issuer_or_core
    response, cookie = start
    state = URI.decode_www_form(URI(response.headers["location"]).query).to_h["state"]
    other_cookie = start.last
    [["code=x&state=#{state}", other_cookie], ["code=x&state=wrong", cookie], ["code=x", cookie],
     ["code=x&state=#{state}", "forged"]].each do |query, jar|
      reply = callback(query, jar)
      assert_equal "/?sign_in=expired", reply.headers["location"], query
    end
    assert_empty @issuer.exchanges
    assert_empty @core.calls
  end

  def test_an_expired_transaction_is_refused
    response, cookie = start
    state = URI.decode_www_form(URI(response.headers["location"]).query).to_h["state"]
    later = MarketWeb::App.new(public_url: PUBLIC_URL, market_api_token: TOKEN, clock: -> { NOW + 601 },
                               ais: MarketWeb::AIS.new(http: @issuer), core: MarketWeb::Core.new(base_url: "http://c", token: TOKEN, http: @core))
    reply = Rack::MockRequest.new(later).get("/auth/aiaiaiai/callback?code=x&state=#{state}",
                                            "HTTP_COOKIE" => "__Host-market_auth=#{cookie}")
    assert_equal "/?sign_in=expired", reply.headers["location"]
  end

  def test_a_declined_sign_in_goes_home_and_spends_the_transaction
    response, cookie = start
    state = URI.decode_www_form(URI(response.headers["location"]).query).to_h["state"]
    reply = callback("error=access_denied&state=#{state}", cookie)
    assert_equal "/?sign_in=declined", reply.headers["location"]
    assert_equal "", cookie_of(reply, "__Host-market_auth")
    assert_nil cookie_of(reply, "__Host-market_session")
  end

  def test_an_id_token_that_fails_any_check_gives_no_session
    {
      "another audience" => { "aud" => "0x1" },
      "another issuer" => { "iss" => "https://evil.example" },
      "another nonce" => { "nonce" => "replayed" },
      "expired" => { "exp" => NOW.to_i - 120 },
      "issued later" => { "iat" => NOW.to_i + 600 },
      "no subject" => { "sub" => "" }
    }.each do |name, override|
      @issuer.claims_override = override
      reply = sign_in
      assert_equal "/?sign_in=unavailable", reply.headers["location"], name
      assert_nil cookie_of(reply, "__Host-market_session"), name
    end
    @issuer.claims_override = {}
    @issuer.sign_with = OpenSSL::PKey.generate_key("ED25519")
    assert_equal "/?sign_in=unavailable", sign_in.headers["location"], "a foreign signature"
    assert_empty @core.calls
  end

  def test_core_refusal_or_an_inactive_user_gives_no_session
    @core.status = 422
    assert_equal "/?sign_in=unavailable", sign_in.headers["location"]
    @core.status = 200
    @core.user_status = "blocked"
    reply = sign_in
    assert_equal "/?sign_in=unavailable", reply.headers["location"]
    assert_nil cookie_of(reply, "__Host-market_session")
  end

  def test_an_incomplete_core_user_gives_no_session
    without_status = @core.user.merge(attributes: { role: "client" })
    with_null_status = @core.user.merge(attributes: { role: "client", status: nil })
    [without_status, with_null_status, @core.user.merge(id: nil), @core.user.merge(id: ""),
     @core.user.merge(id: 7), @core.user.except(:id)].each do |user|
      @core.user = user
      reply = sign_in
      assert_equal "/?sign_in=unavailable", reply.headers["location"], user.inspect
      assert_nil cookie_of(reply, "__Host-market_session"), user.inspect
    end
  end

  def test_the_return_path_stays_on_this_host
    ["https://evil.example/", "//evil.example/", "/\\evil.example", "javascript:alert(1)", "relative"].each do |target|
      assert_equal "/", sign_in(target).headers["location"], target
    end
  end

  # WHATWG URL parsing drops tabs and newlines, so these would become "//evil.example".
  def test_a_return_path_with_control_characters_is_refused
    ["/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "/\r\nset-cookie: x=1", "/\x00/evil", "/\x7f/evil"].each do |target|
      assert_equal "/", sign_in(target).headers["location"], target.inspect
    end
    %w[%09 %0A %0D %0D%0A].each do |encoded|
      response = @request.get("/auth/aiaiaiai/start?return=/#{encoded}/evil.example")
      cookie = cookie_of(response, "__Host-market_auth")
      location = response.headers["location"]
      code = @issuer.authorize(location)
      state = URI.decode_www_form(URI(location).query).to_h["state"]
      assert_equal "/", callback("code=#{code}&state=#{state}", cookie).headers["location"], encoded
    end
    assert_equal "/orders?page=2", sign_in("/orders?page=2").headers["location"]
  end

  def test_a_forged_or_missing_session_is_signed_out
    assert_equal 401, @request.get("/auth/session").status
    assert_equal 401, @request.get("/auth/session", "HTTP_COOKIE" => "__Host-market_session=forged").status
    auth = cookie_of(start.first, "__Host-market_auth")
    assert_equal 401, @request.get("/auth/session", "HTTP_COOKIE" => "__Host-market_session=#{auth}").status,
                 "a transaction cookie is not a session"
  end

  def test_sign_out_clears_the_session_only_from_this_site
    cross = @request.post("/auth/logout", "HTTP_ORIGIN" => "https://evil.example")
    assert_equal 403, cross.status
    reply = @request.post("/auth/logout", "HTTP_ORIGIN" => PUBLIC_URL)
    assert_equal 303, reply.status
    assert_equal "", cookie_of(reply, "__Host-market_session")
  end

  def test_webapp_core_modules_come_from_its_private_service
    @assets["/revision.txt"] = [200, "#{'b' * 40}\n"]
    @assets["/#{'b' * 40}/index.js"] = [200, "export function mountMarketApp() {}"]
    manifest = @request.get("/core/revision.txt")
    assert_equal [200, "no-store"], [manifest.status, manifest.headers["cache-control"]]
    module_reply = @request.get("/core/#{'b' * 40}/index.js")
    assert_equal 200, module_reply.status
    assert_equal "public, max-age=31536000, immutable", module_reply.headers["cache-control"]
    assert_equal 404, @request.get("/core/#{'c' * 40}/index.js").status
    assert_equal 404, @request.get("/core/../secrets.js").status
    @assets["/revision.txt"] = [502, ""]
    assert_equal 503, @request.get("/core/revision.txt").status
  end

  def test_the_page_is_served_with_a_strict_policy
    page = @request.get("/")
    assert_equal 200, page.status
    assert_includes page.body, "/app.js"
    assert_includes page.headers["content-security-policy"], "script-src 'self'"
    assert_includes page.headers["content-security-policy"], "frame-ancestors 'none'"
    assert_equal 404, @request.get("/Gemfile").status
  end
end
