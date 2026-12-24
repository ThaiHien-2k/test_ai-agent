# VulnShop Lab (local demonstration only)

This intentionally vulnerable frontend and backend is for showing a security-testing workflow. All data is fictional and the Node server binds only to `127.0.0.1`.

## Run

```powershell
cd local_demo_site
node server.js
```

Open `http://127.0.0.1:3000`.

| Module | Demonstrated issue | Severity |
| --- | --- | --- |
| Injection | Synthetic SQL error response to active-scan payloads | Critical |
| Browser attacks | Reflected XSS | High |
| Auth & access control | IDOR / BOLA | Critical |
| Config & architecture | Debug configuration disclosure | High |
| Encryption | Base64 used as “encryption” | High |
| Business logic | Client-controlled price | High |
| File handling | Synthetic passwd fixture for traversal payloads | Critical |

Do not expose this application to a network or reuse its insecure patterns in production.
