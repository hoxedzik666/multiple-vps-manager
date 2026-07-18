import json
import os
import time
import uuid

import hvac
from flask import session

from config import CREDENTIALS_FILE, CREDENTIALS_FILE_ENC, PASSPHRASE_TTL


def _vault_client():
    """Return (client, mount_point, base_path) or (None, None, None) if unconfigured."""
    addr = os.environ.get("VAULT_ADDR")
    token = os.environ.get("VAULT_TOKEN")
    base = os.environ.get("VAULT_SECRET_PATH", "")
    if not (addr and token and base):
        return None, None, None
    client = hvac.Client(url=addr, token=token)
    if not client.is_authenticated():
        return None, None, None
    parts = base.strip("/").split("/")
    mount = parts[0]
    path = "/".join(parts[1:]) if len(parts) > 1 else ""
    return client, mount, path


def load_credentials():
    enc_key = os.environ.get("CREDENTIALS_KEY")
    if enc_key:
        try:
            from cryptography.fernet import Fernet
            f = Fernet(enc_key.encode())
            with open(CREDENTIALS_FILE_ENC, "rb") as fh:
                return json.loads(f.decrypt(fh.read()).decode())
        except Exception:
            return []

    vault_creds = []
    client, mount, base_path = _vault_client()
    if client:
        try:
            keys = (
                client.secrets.kv.v2
                .list_secrets(mount_point=mount, path=base_path or "")
                .get("data", {}).get("keys", [])
            )
            for k in keys:
                try:
                    secret = client.secrets.kv.v2.read_secret_version(
                        mount_point=mount, path=(base_path + "/" + k).strip("/")
                    )
                    data = secret.get("data", {}).get("data", {})
                    if data:
                        vault_creds.append(data)
                except Exception:
                    continue
        except Exception:
            pass

    try:
        with open(CREDENTIALS_FILE, "r", encoding="utf-8") as fh:
            local = json.load(fh)
    except Exception:
        local = []

    # Local entries take precedence over Vault entries with the same name
    merged = {c.get("name"): c for c in vault_creds}
    for c in local:
        merged[c.get("name")] = c
    return list(merged.values())


def save_credentials(creds):
    client, mount, base_path = _vault_client()
    if client:
        for c in creds:
            name = c.get("name") or str(uuid.uuid4())
            path = (base_path + "/" + name).strip("/")
            try:
                client.secrets.kv.v2.create_or_update_secret(
                    mount_point=mount, path=path, secret=c
                )
            except Exception:
                continue

    enc_key = os.environ.get("CREDENTIALS_KEY")
    if enc_key:
        try:
            from cryptography.fernet import Fernet
            f = Fernet(enc_key.encode())
            with open(CREDENTIALS_FILE_ENC, "wb") as fh:
                fh.write(f.encrypt(json.dumps(creds).encode()))
        except Exception:
            pass

    try:
        with open(CREDENTIALS_FILE, "w", encoding="utf-8") as fh:
            json.dump(creds, fh, indent=2)
    except Exception:
        pass


def get_credential_by_name(name):
    client, mount, base_path = _vault_client()
    if client:
        try:
            path = (base_path + "/" + name).strip("/")
            secret = client.secrets.kv.v2.read_secret_version(mount_point=mount, path=path)
            data = secret.get("data", {}).get("data", {})
            if data:
                cred = dict(data)
                _inject_passphrase(cred, name)
                return cred
        except Exception:
            pass

    cred = next((c for c in load_credentials() if c.get("name") == name), None)
    if cred:
        cred = dict(cred)
        _inject_passphrase(cred, name)
    return cred


def _inject_passphrase(cred, name):
    passphrases = session.get("passphrases", {})
    entry = passphrases.get(name)
    if not entry:
        return
    if time.time() - entry.get("ts", 0) < PASSPHRASE_TTL:
        cred["passphrase"] = entry.get("v")
    else:
        passphrases.pop(name, None)
        session["passphrases"] = passphrases
