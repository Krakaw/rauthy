# Rauthy 🦖🛡️

Rauthy is a simple web service that requires a user to first authenticate using a query token, a header token or a basic auth username and password.
After they have authenticated their IP is stored and that IP will no longer require any authentication.

## Usage

Ensure your nginx configuration supports [subrequest authentication](https://docs.nginx.com/nginx/admin-guide/security-controls/configuring-subrequest-authentication/)

Download the latest release from [Github](https://github.com/Krakaw/rauthy/releases)

Set your .env

### Clients

There are multiple ways to authenticate against Rauthy

##### IP Auth

##### Basic Auth

##### Authorization TOKEN header

##### X-Bypass-Token TOKEN header

##### Query parameter ?token=TOKEN

##### Path parameter /path/parameters/TOKEN

```bash
curl https://raw.githubusercontent.com/Krakaw/rauthy/main/.env.sample -o .env
# Add a username and password
rauthy user -u username -p password
# Add an optional command to be run on successful auth
rauthy cmd -u username -c 'echo "my command"'
# Remove a user: their password, tokens, commands and allow-listed IPs
rauthy user -u username -D
# Start the server
./rauthy
```

The subcommands can be run at any time, including while the server is running. When a server is
listening on `LISTEN` the change is sent to it, so it applies immediately and the server writes
the auth file; the CLI only writes the file itself when nothing is listening. The server is
therefore always the sole writer of the file, and never out of step with it.

Configure nginx

```nginx
location /private {
    auth_request /auth;
    #...
}

location = /auth {
    internal;
    proxy_pass                          http://127.0.0.1:3031$request_uri;
    proxy_pass_request_body             off;
    proxy_set_header                    Content-Length "";
    proxy_set_header X-Real-IP          $remote_addr;
    proxy_set_header X-Forwarded-For    $proxy_add_x_forwarded_for;
    proxy_pass_request_headers          on;
}
```

`$proxy_add_x_forwarded_for` matters: it appends the address nginx actually saw to whatever the
visitor sent, so the rightmost entry is the true one. Rauthy reads that header only from an
address in `TRUSTED_PROXIES` (loopback by default) and reads it from the right — a visitor cannot
name their own IP and land on the allow list. If your proxy is not on this host, or Rauthy runs in
a container, set `TRUSTED_PROXIES` to the proxy's address or network; otherwise every request
arrives from that one address and the first successful auth allow-lists everyone behind it.

Note that `$request_uri` forwards the visitor's original path, so a request for `/reload` arrives
at Rauthy on that path. The admin endpoints (`/reload`, `/mutate`, `POST /user`) always require a
secret in an `x-rauthy-admin` header, refuse any request carrying an `Origin`, and require
`Content-Type: application/json` on the two that take a body. A request that fails any of those is
treated as an ordinary auth check.

There is no loopback exemption, because a reverse proxy forwarding a visitor's request *is* a
loopback client — which made those endpoints reachable from the internet. You do not have to
configure anything for this: if `ADMIN_TOKEN` is unset, Rauthy generates a secret on first start
and writes it to `$AUTH_FILE.admin` with mode `0600`. The CLI reads it from there, so
`rauthy user -u alice -p ...` against a running server works as before. Set `ADMIN_TOKEN` yourself
only when something off this host has to reach those endpoints.

Commands registered with `rauthy cmd` no longer inherit Rauthy's environment — they get `PATH`,
`HOME`, `LANG`, `TZ` and a `RAUTHY_USER` naming whoever authenticated, and nothing else. Rauthy's
own environment holds `ADMIN_TOKEN`, so a command handed all of it was a way to read every secret
Rauthy was started with.

Rauthy no longer serves `GET /status` on `LISTEN`. It answered `200` with no credentials, and
because nginx reads any 2xx as "serve it", `https://yoursite/status` was an unauthenticated way
past the gate on every site Rauthy guarded. Set `HEALTH_LISTEN` to give the health endpoint a
socket of its own — the Docker image binds it to `127.0.0.1:3032`.

After a successful password or token auth, the client's IP is allow-listed and needs no
credentials at all. Set `IP_TTL` (`30d`, `12h`, `90m`, `45s`, or seconds) so those entries expire
— a dynamic address changes hands, and whoever gets it next inherits the access. The clock starts
when the entry is granted and using it doesn't extend it, so a user re-authenticates once per
`IP_TTL`. Leave `IP_TTL` unset and entries never expire, which is what Rauthy has always done;
entries carried over from an older `auth.json` have no recorded age and never expire either, so
`rauthy ip -C` is how you start fresh.

Domain matching was removed in favour of nothing: it authorized a request whose `Host` header
matched a regex, and `Host` is written by the client, so `Host: example.com` was enough to get
in. If you want a vhost to be public, give it a `location` with no `auth_request`.

An address that offers ten credentials that don't work inside a minute stops having its
credentials checked for a minute. Requests carrying no credentials aren't counted, so a browser's
first unauthenticated request costs nothing.

A path segment that matches no token has its own, much looser budget — a hundred a minute — because
a URL that isn't a token is the ordinary case and a page full of assets is a hundred of them.
It used to have no budget at all, which made the path the one channel a token could be guessed at
for free. Spending it stops path tokens being read from that address for a minute and costs the
request nothing else; a password or a header token still works. Set `ALLOW_PATH_TOKEN=false` to
close the channel outright, which is worth doing unless something is using it — a credential in the
path is a credential in every access log, browser history and `Referer` between Rauthy and the
client.

Passwords are stored as argon2id hashes and bypass tokens as SHA-256, so nothing that reads
`auth.json` gets a working credential out of it. A file written by an older Rauthy stored passwords
as `base64("user:pass")` and tokens verbatim; it is upgraded in place the first time this version
reads it and nobody has to re-enrol, but **any backup or snapshot of the old file is still a copy of
every password and token**. A new bypass token must be at least 24 characters: it's looked up by
value and never expires, so its length is the only work a guesser has to do.

Set `MAX_ALLOWED_IPS` to bound the list. Every new address is an entry and every entry is rewritten
with the whole file on the auth path, so an unbounded list is unbounded work per request as well as
unbounded disk. Reaching the limit drops the oldest entries, whose owners authenticate again.
`IGNORE_IP=true` now also stops entries being *recorded* — it used to guard only the check, so an
operator who had turned IP auth off went on quietly collecting a list that would all become live
the day anyone turned it back on.

Set `TOKEN_TTL` so bypass tokens expire too. A token is used verbatim and gets written down — in a
bookmark, a cron line, a chat message — so a leaked one works until something ends it. As with
`IP_TTL`, tokens carried over from an older `auth.json` have no recorded age and never expire;
`rauthy bypass -c` clears them.

`rauthy user -u alice -D` removes a user completely — password, tokens, commands, and the allow-list
entries they hold. That last part is why it exists: an allow-listed address needs no credentials at
all, so removing only the password leaves every address they ever logged in from still able to get
in. An address added by hand with `rauthy ip -a` has no user on it and is left alone.

### Docker

```bash
docker build -t rauthy:latest .
docker-compose up
```

The image runs as a non-root `rauthy` user (uid 999) whose home, `/var/lib/rauthy`, is the state
directory — see the comment in `docker-compose.yml` if you are moving an existing volume over from
`/root/config`.

Inside a container every request arrives from Docker's NAT gateway — nginx included — so
`X-Forwarded-For` is the only thing that knows which client a request came from, and
`docker-compose.yml` trusts the gateway so Rauthy reads it. It names a network with a fixed subnet
so that `TRUSTED_PROXIES` can be the gateway's single address; on the default bridge that address
is assigned at runtime, which is why it used to name the whole of RFC 1918 — and every container on
the bridge with it. Trusting a proxy means believing its account of who a request is from, and an
allow-listed address needs no credentials, so that list is everything that can name itself and be
let in. Rauthy warns at startup when it covers more than 256 addresses off this machine. If nginx
runs on another machine, publish the port properly and set `TRUSTED_PROXIES` to that machine.

### systemd

`scripts/rauthy.service` is an example unit for running rauthy as a service. It keeps the auth file
in `/var/lib/rauthy/auth.json`, and `systemctl reload rauthy` makes a running server pick up
changes made with the CLI. See the comments at the top of the file for install steps.

`scripts/rauthyctl` is a companion wrapper for editing the auth file once rauthy runs as a service:
it invokes the CLI as the service user so the file keeps its ownership, then reloads the running
server.

```bash
./rauthyctl user   -u alice -p hunter2
./rauthyctl bypass -u alice -a s3cret-token
./rauthyctl ip     -d 192.168.1.50
```

### Installation

```bash
git clone https://github.com/Krakaw/rauthy.git
cd rauthy
cp .env.sample .env
cargo run
```

## License
[MIT](https://choosealicense.com/licenses/mit/)
