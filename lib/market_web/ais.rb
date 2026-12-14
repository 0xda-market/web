# frozen_string_literal: true

require "base64"
require "json"
require "net/http"
require "openssl"
require "uri"

module MarketWeb
  # The aiaiaiai AIS sign-in of 0xda-market: OIDC code + PKCE as a public
  # client, EdDSA id_token checked against the issuer's JWKS.
  class AIS
    ISSUER = "https://auth.aiaiaiai.org"
    CLIENT_ID = "0xda-market"
    # The market entry on AIS: the path pins the client (aiaiaiai-org/4x-ais).
    ENTRY_PATH = "/market"
    JWKS_TTL = 600
    CLOCK_SKEW = 60

    class Error < StandardError; end

    def initialize(issuer: ISSUER, http: nil, clock: -> { Time.now })
      @issuer = issuer
      @http = http || method(:default_http)
      @clock = clock
      @keys = nil
      @keys_at = nil
    end

    def authorization_url(redirect_uri:, state:, nonce:, verifier:)
      challenge = Base64.urlsafe_encode64(OpenSSL::Digest::SHA256.digest(verifier), padding: false)
      query = URI.encode_www_form(response_type: "code", redirect_uri: redirect_uri, scope: "openid pub_dress",
                                  state: state, nonce: nonce, code_challenge: challenge,
                                  code_challenge_method: "S256")
      "#{@issuer}#{ENTRY_PATH}?#{query}"
    end

    # The verified claims of the id_token for this code.
    def exchange(code:, redirect_uri:, verifier:, nonce:)
      status, body = @http.call(:post, "#{@issuer}/token",
                                URI.encode_www_form(grant_type: "authorization_code", code: code,
                                                    redirect_uri: redirect_uri, code_verifier: verifier,
                                                    client_id: CLIENT_ID))
      raise Error, "token exchange failed (#{status})" unless status == 200

      token = JSON.parse(body)["id_token"]
      raise Error, "no id_token" unless token.is_a?(String)

      verify(token, nonce: nonce)
    rescue JSON::ParserError
      raise Error, "token response is not JSON"
    end

    def verify(token, nonce:)
      header64, claims64, signature64 = token.split(".", -1)
      raise Error, "malformed id_token" unless signature64 && token.count(".") == 2

      header = JSON.parse(decode(header64))
      raise Error, "unexpected algorithm" unless header["alg"] == "EdDSA"

      key = key_for(header["kid"])
      unless key.verify(nil, decode(signature64), "#{header64}.#{claims64}")
        raise Error, "bad id_token signature"
      end

      claims = JSON.parse(decode(claims64))
      now = @clock.call.to_i
      checks = {
        "issuer" => claims["iss"] == @issuer,
        "audience" => Array(claims["aud"]) == [CLIENT_ID],
        "expiry" => claims["exp"].is_a?(Integer) && claims["exp"] > now - CLOCK_SKEW,
        "issued at" => claims["iat"].is_a?(Integer) && claims["iat"] <= now + CLOCK_SKEW,
        "nonce" => claims["nonce"].is_a?(String) && OpenSSL.secure_compare(claims["nonce"], nonce),
        "subject" => claims["sub"].is_a?(String) && !claims["sub"].empty?
      }
      failed = checks.reject { |_, ok| ok }.keys
      raise Error, "id_token #{failed.join(', ')} rejected" unless failed.empty?

      claims
    rescue JSON::ParserError, ArgumentError
      raise Error, "malformed id_token"
    end

    private

    def key_for(kid)
      keys = jwks
      key = keys[kid]
      return key if key

      # A rotated key: read the set once more before refusing.
      @keys = nil
      jwks.fetch(kid) { raise Error, "unknown signing key" }
    end

    def jwks
      now = @clock.call.to_i
      return @keys if @keys && now - @keys_at < JWKS_TTL

      status, body = @http.call(:get, "#{@issuer}/.well-known/jwks.json", nil)
      raise Error, "jwks unavailable (#{status})" unless status == 200

      @keys = JSON.parse(body).fetch("keys").each_with_object({}) do |jwk, keys|
        next unless jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519"

        keys[jwk["kid"]] = OpenSSL::PKey.new_raw_public_key("ED25519", decode(jwk.fetch("x")))
      end
      @keys_at = now
      @keys
    end

    def decode(part)
      Base64.urlsafe_decode64(part.to_s + ("=" * ((4 - (part.to_s.length % 4)) % 4)))
    end

    def default_http(verb, url, form)
      uri = URI(url)
      Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 3, read_timeout: 5) do |http|
        request = verb == :post ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
        if form
          request["content-type"] = "application/x-www-form-urlencoded"
          request.body = form
        end
        response = http.request(request)
        [response.code.to_i, response.body.to_s]
      end
    rescue IOError, SocketError, SystemCallError, Net::OpenTimeout, Net::ReadTimeout, OpenSSL::SSL::SSLError => error
      raise Error, "issuer unreachable (#{error.class})"
    end
  end
end
