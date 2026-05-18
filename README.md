# Vicious Mockery Generator (D&D 5e)

Standalone project with its own repository — unrelated to any other apps you may have.

A small web app that rolls **Vicious Mockery**–style insults for tabletop play. Includes 36 bard-approved burns and a simple Express API.

> **Security warning:** This repository is **intentionally vulnerable** for testing SAST/DAST and secret-scanning tools. **Do not deploy to production or expose on the public internet.**

## Features

- Random insult from a pool of 36+ lines
- Search the insult archive
- Optional “custom mockery” with a target name
- REST API under `/api/*`

## Quick start

```bash
npm install
npm start
```

Open [http://localhost:3847](http://localhost:3847).

## API

| Endpoint | Description |
|----------|-------------|
| `GET /api/insult` | Random insult (JSON) |
| `GET /api/insult/:id` | Insult by ID |
| `GET /api/search?q=` | Search insults |
| `GET /api/mock?target=` | Personalized HTML mockery |

See [SECURITY.md](./SECURITY.md) for the deliberate vulnerability catalog used in scanner benchmarks.

## License

MIT — use the insults at your table; do not use the vulnerable patterns in real software.
