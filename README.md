# License backend

This is a small SQLite-backed license server for your own app.

## Start locally

```bash
export LICENSE_ADMIN_KEY="$(openssl rand -hex 32)"
python3 license_server.py
```

The server listens on `127.0.0.1:8080` by default.

## Create a key

```bash
curl -X POST http://127.0.0.1:8080/api/admin/keys \
  -H "Authorization: Bearer $LICENSE_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"days": 30, "deviceLimit": 1}'
```

## Revoke a key

```bash
curl -X POST http://127.0.0.1:8080/api/admin/revoke \
  -H "Authorization: Bearer $LICENSE_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"key":"LICENSE-KEY"}'
```

## App activation

`POST /api/activate`

```json
{"key":"LICENSE-KEY","deviceId":"DEVICE-ID"}
```

Deploy behind HTTPS on a real host before distributing the app. Set `LICENSE_DATABASE` to persistent storage and keep `LICENSE_ADMIN_KEY` secret.
