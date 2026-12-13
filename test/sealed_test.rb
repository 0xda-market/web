# frozen_string_literal: true

require_relative "test_helper"

class SealedTest < Minitest::Test
  NOW = Time.utc(2026, 12, 13)

  def sealed(purpose = "session", token = "token")
    MarketWeb::Sealed.new(MarketWeb::Sealed.derive(token, purpose), purpose)
  end

  def test_a_sealed_document_opens_only_unchanged_unexpired_and_for_its_purpose
    value = sealed.seal({ "user" => "u" }, expires_at: NOW + 60)
    assert_equal "u", sealed.open(value, now: NOW)["user"]
    assert_nil sealed.open(value, now: NOW + 61)
    assert_nil sealed("auth").open(value, now: NOW), "another purpose has another key"
    assert_nil sealed("session", "rotated").open(value, now: NOW), "a rotated token signs everyone out"
    tampered = value.dup
    tampered[-2] = tampered[-2] == "A" ? "B" : "A"
    assert_nil sealed.open(tampered, now: NOW)
    assert_nil sealed.open("", now: NOW)
    assert_nil sealed.open("%%%", now: NOW)
  end

  def test_a_token_is_required
    assert_raises(ArgumentError) { MarketWeb::Sealed.derive("", "session") }
  end
end
