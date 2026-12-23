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
# Start the server
./rauthy
```

The subcommands can be run at any time, including while the server is running. When a server is
listening on `LISTEN` the change is sent to it, so it applies immediately and the server stores
it; the CLI only writes the database itself when nothing is listening. The server is therefore
always the sole writer of that state, and never out of step with it.

### Storage

Everything is in one SQLite file, `DB_FILE`: users, tokens, the allow list, commands and the access
log. It is readable by its owner only, because it holds working credentials.

**Upgrading from `auth.json`:** leave `AUTH_FILE` set. The first start creates the database
(`rauthy.db` beside `AUTH_FILE`, unless `DB_FILE` says otherwise) and imports the json file once.
After that the json file is neither read nor written. It is left in place so you can go back, but it
still holds working credentials, so delete it once you are happy.

Back it up with `sqlite3 rauthy.db ".backup copy.db"`. Copying the file while rauthy runs can miss
recent changes, which sit in `rauthy.db-wal` for a while.

### Admin UI

Manage users, tokens and allowed IPs, and see access stats and a searchable log. Off by default:

```bash
ADMIN_LISTEN=127.0.0.1:3032 ADMIN_PASSWORD='a long password' ./rauthy
```

Open http://127.0.0.1:3032 and sign in as `admin`.

- Keep that port on loopback, or behind TLS. The password is sent with every request.
- Requests are logged only while the UI is on, and kept for `LOG_RETENTION_DAYS` (default 30), up to
  the latest 2 million. The log has each full address, up to 1,000 characters. Rauthy's own tokens
  are masked, but anything else a site puts in its URLs, such as a password reset code, is not.
- A wrong token in a path counts as "Asked to log in", because it looks like any other path.
  Requests from an address several users share are listed under all their names together.
- Login commands can be viewed and removed, not added, so the admin password does not give shell
  access. Add them with `rauthy cmd`.

### nginx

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
    proxy_set_header Host               $host;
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
at Rauthy on that path. Set `ADMIN_TOKEN` whenever Rauthy sits behind a proxy: the admin endpoints
(`/reload`, `/mutate`, `POST /user`) then require it in an `x-rauthy-admin` header, and a request
without it is treated as an ordinary auth check. Without `ADMIN_TOKEN` they accept any client on
the loopback interface, which includes the proxy — so registering a command (`rauthy cmd`, or the
`command` field of `POST /user`) against a running server requires `ADMIN_TOKEN` regardless, since
a command runs a process.

After a successful password or token auth, the client's IP is allow-listed and needs no
credentials at all. Set `IP_TTL` (`30d`, `12h`, `90m`, `45s`, or seconds) so those entries expire
— a dynamic address changes hands, and whoever gets it next inherits the access. The clock starts
when the entry is granted and using it doesn't extend it, so a user re-authenticates once per
`IP_TTL`. Leave `IP_TTL` unset and entries never expire, which is what Rauthy has always done;
entries imported from an older `auth.json` have no recorded age and never expire either, so
`rauthy ip -C` is how you start fresh.

`GET /status` answers `200` only to a direct health check. A request forwarded by a proxy, which is
one carrying `X-Forwarded-For` or `X-Real-IP`, gets an ordinary auth check, so a protected site can
have a `/status` page of its own.

Domain matching was removed in favour of nothing: it authorized a request whose `Host` header
matched a regex, and `Host` is written by the client, so `Host: example.com` was enough to get
in. If you want a vhost to be public, give it a `location` with no `auth_request`.

An address that offers ten credentials that don't work inside a minute stops having its
credentials checked for a minute. Requests carrying no credentials aren't counted, so a browser's
first unauthenticated request costs nothing.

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
`docker-compose.yml` trusts the gateway so Rauthy reads it. That is safe only because the port is
bound to `127.0.0.1`: nginx on the host can reach it and nothing else can. Publish the port more
widely and anything that reaches it inherits that trust and can name its own address. If nginx
runs on another machine, publish the port properly and narrow `TRUSTED_PROXIES` to that machine.

### systemd

`scripts/rauthy.service` is an example unit for running rauthy as a service. It keeps the
database in `/var/lib/rauthy/rauthy.db`, and `systemctl reload rauthy` makes a running server pick
up edits made to it by hand. See the comments at the top of the file for install steps.

`scripts/rauthyctl` is a companion wrapper for the CLI once rauthy runs as a service:
it invokes the CLI as the service user so the database keeps its ownership. The CLI sends the change
to the running server, so no reload is needed.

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
