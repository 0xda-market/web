# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

module MarketWeb
  # Short JSON documents sealed into cookies with AES-256-GCM. The key is
  # derived from MARKET_API_TOKEN, so the host holds no secret of its own;
  # rotating that token signs everyone out.
  class Sealed
    def self.derive(token, purpose)
      raise ArgumentError, "MARKET_API_TOKEN is required" if token.to_s.empty?

      OpenSSL::KDF.hkdf(token, salt: "0xda-market/web", info: "market-web #{purpose} v1",
                               length: 32, hash: "SHA256")
    end

    def initialize(key, purpose)
      @key = key
      @aad = "market-web/#{purpose}"
    end

    def seal(document, expires_at:)
      cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
      cipher.key = @key
      iv = cipher.random_iv
      cipher.auth_data = @aad
      body = cipher.update(JSON.generate(document.merge("exp" => expires_at.to_i))) + cipher.final
      Base64.urlsafe_encode64(iv + cipher.auth_tag + body, padding: false)
    end

    # nil for anything forged, damaged or expired.
    def open(value, now: Time.now)
      raw = Base64.urlsafe_decode64(value.to_s)
      return nil if raw.bytesize < 29

      cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      cipher.key = @key
      cipher.iv = raw.byteslice(0, 12)
      cipher.auth_tag = raw.byteslice(12, 16)
      cipher.auth_data = @aad
      document = JSON.parse(cipher.update(raw.byteslice(28..)) + cipher.final)
      document.is_a?(Hash) && document["exp"].is_a?(Integer) && document["exp"] > now.to_i ? document : nil
    rescue ArgumentError, OpenSSL::Cipher::CipherError, JSON::ParserError
      nil
    end
  end
end
