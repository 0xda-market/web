<p align="center">
  <img src="https://raw.githubusercontent.com/0xda-market/.github/master/profile/assets/0xda-market.gif" alt="0xda-market animated logo" width="256">
</p>

# 0xda-market web

The browser host of 0xda-market at `https://market.nilx.one`. It owns only
what a browser needs beyond [`webapp-core`](https://github.com/0xda-market/webapp-core):
the aiaiaiai AIS sign-in, the session cookie and the page that mounts
`webapp-core`. Products, categories, catalog and checkout UI change in
`webapp-core`, not here.

## Routes on market.nilx.one

| Path | Owner |
| --- | --- |
| `/` | this host |
| `/api/` | [`core`](https://github.com/0xda-market/core), prefix stripped |
| `/bot/` | [`telegram-bot`](https://github.com/0xda-market/telegram-bot) |

## Sign-in

0xda-market is a public client of aiaiaiai AIS (`aiaiaiai-org/4x-ais`), with
entry `https://auth.aiaiaiai.org/market`.

1. `GET /auth/aiaiaiai/start?return=/path` creates `state`, `nonce` and a PKCE
   verifier, keeps them in a 10-minute sealed cookie and redirects to
   `auth.aiaiaiai.org/market`.
2. `GET /auth/aiaiaiai/callback` checks `state` against that cookie, exchanges
   the code at `/token` (no client secret), and verifies the EdDSA `id_token`
   against the issuer's JWKS: issuer, audience `0xda-market`, expiry, nonce.
3. The verified person goes to core's `POST /v1/auth/external` as provider
   `aiaiaiai`, with the pairwise `sub` as the provider user id. Core returns
   the stable market user.
4. The host sets a 30-day sealed session cookie and returns to the path the
   start named (only paths on this host).

`GET /auth/session` answers who is signed in; `POST /auth/logout` signs out. Both
stay under `/auth/`, which the ingress keeps on this host: `/api/` is Core.
Telegram login belongs to the bot, at `/bot?provider=telegram`.

## Configuration

| Name | Kind | Meaning |
| --- | --- | --- |
| `MARKET_API_TOKEN` | secret | core `PUBLIC_API_TOKEN`; also the root the cookie keys are derived from (HKDF, one key per purpose) |
| `MARKET_API_URL` | infra contract | core inside the network, `http://market-api-production:1927` |
| `PUBLIC_URL` | optional | default `https://market.nilx.one` |
| `RELEASE_SHA` | image | the built commit, shown by `/health` |

The issuer is the constant `https://auth.aiaiaiai.org`. Rotating
`MARKET_API_TOKEN` signs everyone out. `webapp-core` modules come from its
private service `market-webapp-production:1927` under `/core/<revision>/`.

## Development

```sh
bundle install
bundle exec rake
MARKET_API_TOKEN=dev MARKET_API_URL=http://localhost:9292 PUBLIC_URL=http://localhost:1927 bin/start
```

`.github/workflows/ci.yml` tests every change and, on `main`, publishes the
attested image `ghcr.io/0xda-market/web:<commit>`. Deployment is infra's
reconcile of the `market-web-production` contract.
