#!/usr/bin/env python3
import os, json
import hvac

CREDS_FILE = os.path.join(os.path.dirname(__file__), '..', 'web', 'credentials.json')
VAULT_ADDR = os.environ.get('VAULT_ADDR')
VAULT_TOKEN = os.environ.get('VAULT_TOKEN')
VAULT_BASE = os.environ.get('VAULT_SECRET_PATH')

if not (VAULT_ADDR and VAULT_TOKEN and VAULT_BASE):
    print('Please set VAULT_ADDR, VAULT_TOKEN and VAULT_SECRET_PATH in env')
    exit(1)

with open(CREDS_FILE, 'r', encoding='utf-8') as f:
    creds = json.load(f)

client = hvac.Client(url=VAULT_ADDR, token=VAULT_TOKEN)
if not client.is_authenticated():
    print('Vault auth failed')
    exit(2)

parts = VAULT_BASE.strip('/').split('/')
mount_point = parts[0]
base_path = '/'.join(parts[1:]) if len(parts) > 1 else ''

for c in creds:
    name = c.get('name') or c.get('id')
    if not name:
        print('Skipping cred without name')
        continue
    path = (base_path + '/' + name).strip('/')
    try:
        client.secrets.kv.v2.create_or_update_secret(mount_point=mount_point, path=path, secret=c)
        print('Wrote', name)
    except Exception as e:
        print('Error writing', name, e)
