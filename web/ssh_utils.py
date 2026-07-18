import io
import traceback

import paramiko


def ssh_run(cred, cmd, timeout=10):
    host = cred.get("host")
    port = int(cred.get("port", 22) or 22)
    user = cred.get("user")
    auth_type = cred.get("auth_type", "password")
    passphrase = cred.get("passphrase") or cred.get("key_passphrase") or None

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        if auth_type == "key" and cred.get("private_key"):
            pkey = _load_pkey(cred["private_key"], passphrase)
            client.connect(hostname=host, port=port, username=user, pkey=pkey, timeout=timeout)
        else:
            client.connect(
                hostname=host, port=port, username=user,
                password=cred.get("password"), timeout=timeout,
            )
        # No PTY so stdout and stderr remain separate channels
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors="ignore")
        err = stderr.read().decode(errors="ignore")
        exit_status = stdout.channel.recv_exit_status()
        return {"ok": exit_status == 0, "exit_code": exit_status, "out": out, "err": err}
    except Exception as e:
        return {"ok": False, "error": str(e), "trace": traceback.format_exc()}
    finally:
        try:
            client.close()
        except Exception:
            pass


def make_ssh_client(cred, timeout=10):
    """Return a connected SSHClient. Caller MUST call client.close()."""
    host = cred.get("host")
    port = int(cred.get("port", 22) or 22)
    user = cred.get("user")
    auth_type = cred.get("auth_type", "password")
    passphrase = cred.get("passphrase") or cred.get("key_passphrase") or None

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    if auth_type == "key" and cred.get("private_key"):
        pkey = _load_pkey(cred["private_key"], passphrase)
        client.connect(hostname=host, port=port, username=user, pkey=pkey, timeout=timeout)
    else:
        client.connect(hostname=host, port=port, username=user,
                       password=cred.get("password"), timeout=timeout)
    return client


def _load_pkey(pkey_text, passphrase):
    """Try each key type in order; raise the last error if all fail."""
    key_classes = [paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey]
    # DSSKey removed in paramiko ≥ 3.x
    last_exc = None
    for cls in key_classes:
        try:
            return cls.from_private_key(io.StringIO(pkey_text), password=passphrase)
        except paramiko.ssh_exception.PasswordRequiredException:
            # Key requires a passphrase but none (or wrong one) was supplied
            raise
        except Exception as exc:
            last_exc = exc
    raise ValueError(f"Unsupported or invalid private key: {last_exc}")
