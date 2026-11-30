# Reverse proxy

postmark2jmap speaks plain HTTP on `127.0.0.1` and has no TLS listener. You must put a reverse proxy in front of it. [Caddy](#caddy), [NGINX](#nginx) and [ServanaGo](#servanago) all work. Postmark only calls HTTPS webhooks, so without the proxy no inbound mail arrives.

## What the proxy must do

1. **Terminate TLS** for the public name in `P2J_PUBLIC_URL` (an `https://` address).
2. **Send the whole host to the app**, with the path unchanged. One origin serves JMAP (`/jmap`), OAuth (`/oauth`), the UI (`/ui`), the [Postmark](https://www.postmarkapp.com/?via=tafoya) hooks (`/hooks`) and the discovery files under `/.well-known/`. JMAP clients need the session, API, download and upload URLs on the same origin as the session. If you proxy by path instead, send at least `/jmap`, `/oauth`, `/ui`, `/hooks` and `/.well-known/{jmap,openid-configuration,oauth-authorization-server}`, and do not strip the prefix.
3. **Not buffer responses.** Push uses EventSource, which stalls behind a buffering proxy.
4. **Add the client address to `X-Forwarded-For`.** The app takes the last entry when the connection comes from loopback, for the sign-in log and rate limits. Append to the header; do not overwrite it with a value you set yourself.
5. **Allow large uploads.** Set the body limit to match `P2J_MAX_UPLOAD_MB`.
6. **With `P2J_EXCHANGE=on` only:** a read timeout of at least 15 minutes, and a site with its own certificate for `autodiscover.<domain>` and `exchange.<domain>` per mail domain. See [exchange.md](exchange.md#2-set-up-the-proxy).

Then check it from outside: `curl -i https://mail.example.com/healthz` should answer 200, and `sudo postmark2jmap doctor` should report no problems.

## Caddy

Caddy gets and renews the certificate itself, sets no read timeout and appends `X-Forwarded-For`, so it needs the least setup. Use [`deploy/Caddyfile`](../deploy/Caddyfile):

```caddyfile
mail.example.com {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8080 {
		flush_interval -1
		health_uri /healthz
	}
}
```

Change `mail.example.com` and the port if you used `--listen`. `flush_interval -1` turns off buffering.

## NGINX

[`deploy/nginx.conf`](../deploy/nginx.conf) has a full example. It passes `nginx -t` but has not run in front of a live install yet, so check it with `sudo nginx -t` before reloading. `http2 on` needs NGINX 1.25.1 or newer. The directives that matter:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_read_timeout 900s;
}
```

Also set `client_max_body_size` (NGINX's default is 1 MB). NGINX does not manage certificates; use certbot or your own pair.

## ServanaGo

[ServanaGo](https://github.com/Servanago/Servanago) is a panel that runs its own Caddy, so it replaces the proxy rather than sitting behind one. It owns ports 80 and 443 (stop any other web server first) and handles certificates. Install it from its own docs (`docs/install.md` in its repository), then add a site for your mail host that points at `127.0.0.1:8080`.

For that site, set `extra_routes` to send `/jmap /oauth /ui /hooks /.well-known/{jmap,openid-configuration,oauth-authorization-server}` to the app with the prefix kept. With Exchange on, add `/mapi /EWS /Microsoft-Server-ActiveSync /autodiscover /Autodiscover /OAB` and a read timeout of at least 15 minutes. Each mail domain also needs its own site for `autodiscover.<domain>`.

If you give the app a ServanaGo token, the setup wizard can create these sites for you.
