This directory holds sensitive artifacts that MUST NOT be committed to source control.

- Place real SSL certificates in `myCA.pem` and `myCA.key`.
- Place the SQLite DB as `fluxdrop_users.db`.
- Place a blacklist file as `blklst.txt`.
- Place audit logs as `audit.log`.
- Copy `vars.env.sample` to `vars.env` (domain, paths, ports and other
  settings) and `smtp.env.sample` to `smtp.env` (outgoing mail).
  `credentials_local.env` holds local credentials. `config.py` loads all
  three at startup.
- Copy `host_proxy.json.sample` to `host_proxy.json` to make
  `server_https.py` forward whole subdomains to local services (one entry
  per hostname). Without it no host is proxied.

When deploying, ensure this directory is owned by the service user and is not world-readable.
