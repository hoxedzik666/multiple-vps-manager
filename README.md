# Multiple VPS Manager (scaffold)

This workspace contains a minimal scaffold for a Dockerized admin panel (Flask) and two VPS simulator services. The admin panel will later manage connections to remote VPS instances.

Quick start:

```bash
docker-compose up --build
```

Open http://localhost:5000 to view the admin panel.

Admin features added:
- Session-based login: default user `admin` / password `admin` (change in `web/app.py` or env secret)
- Credentials management UI at `/creds` (stored in `web/credentials.json`) — supports password and private-key auth
- Integrated VPS controls: run commands, fetch logs and uptime via SSH from the admin UI

Simulators and test containers:
- After SSH integration the default `docker-compose.yml` no longer contains test simulator services. To re-enable local simulators, run the installer and opt into simulators, or use the `.instalator/install.sh` script.

Smoke tests:
```bash
cd multiple-vps-manager
docker-compose up --build -d
# From host (requires curl)
./tests/run_smoke.sh
# Or with Python requests
python tests/smoke_test.py
```

Styling:
- UI uses Tailwind Play CDN for a modern responsive design (no build step required)

Vault & Sessions:
- To enable HashiCorp Vault integration set `VAULT_ADDR`, `VAULT_TOKEN`, and `VAULT_SECRET_PATH` in `.env` or environment. The installer can prompt and write these values.
- To enable server-side sessions, ensure `REDIS_URL` points to a Redis instance; docker-compose includes a Redis service by default.

Next steps / notes:
- Vault: credentials are stored under the configured `VAULT_SECRET_PATH` as a JSON payload (key `credentials`). The app uses `hvac` to talk to Vault. Consider using dedicated policies/ACLs limiting write/read to this path.
- Sessions: server-side sessions use Redis when `REDIS_URL` is set; passphrases stored in session are then kept server-side (not client cookies).
- Harden SSH credential handling and rotate secrets; consider integrating a full KMS for production.
