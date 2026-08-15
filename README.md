# docker-compose-doctor

Static **security, reliability, and production-readiness auditor** for `docker-compose.yml` stacks. Catch hardcoded secrets, exposed database ports, `:latest` tags, privileged containers, and missing healthchecks before they hit production.

## Audit Rules

| Rule | Severity | What it checks |
| :--- | :--- | :--- |
| `DC001` | WARNING | Unpinned image tags or `:latest` |
| `DC002` | ERROR | `privileged: true` enabled |
| `DC003` | ERROR | Host namespace sharing (`network_mode`, `pid`, or `ipc: host`) |
| `DC004` | ERROR | Host Docker socket mount (`/var/run/docker.sock`) |
| `DC005` | WARNING | Sensitive datastore ports (`5432`, `3306`, `6379`, `27017`, etc.) exposed on `0.0.0.0` |
| `DC006` | ERROR | Hardcoded secrets (`PASSWORD`, `SECRET`, `API_KEY`, `TOKEN`) in `environment` |
| `DC007` | WARNING | Missing `restart` policy |
| `DC008` | INFO | Missing `healthcheck` block |
| `DC009` | WARNING | Missing memory/CPU resource limits (`mem_limit` or `deploy.resources.limits`) |
| `DC010` | INFO | Container explicitly configured with `user: root` / `0` |

## Quick Start

```bash
pip install -e .

# Audit local docker-compose.yml
docker-compose-doctor examples/docker-compose.sample.yml

# Output Markdown report for Pull Requests
docker-compose-doctor docker-compose.yml --format markdown

# Strict CI gate (fails on warnings or score < 85)
docker-compose-doctor docker-compose.yml --strict --min-score 85 --format json
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT © 2026 Indra Setya Ari Irawan
