# api-security-project

Early OWASP API Security Top 10 checks written against [crAPI](https://github.com/OWASP/crAPI), a deliberately vulnerable API. **Superseded by [api-security-toolkit](https://github.com/Naysrania18/api-security-toolkit)**, which reads an OpenAPI spec and produces JSON, Markdown and SARIF reports. Use that repository for new work.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/Naysrania18/api-security-project)

## What it checks

| Script | Risk |
|---|---|
| `bola.py` | Broken object level authorization |
| `broken_auth.py` | Broken authentication |
| `excessive_data.py` | Excessive data exposure |
| `injection.py` | Injection |
| `security_misconfig.py` | Missing security headers (X-Frame-Options, X-Content-Type-Options, HSTS, CSP, CORS) |

`apisec.py` logs in to crAPI, runs each check and prints the results.

## Getting started

1. Start crAPI locally (it is expected at `http://localhost:8888`).
2. `pip install -r requirements.txt`
3. Set the test account email and password in `apisec.py`.
4. Run `python apisec.py`.

## Known issues

`apisec.py` imports the checks from a `modules` package, but the check files sit in the repository root. Move them into a `modules/` folder before running.

## Scope

Run this only against your own crAPI instance or another system you have written permission to test.

## License

The Apache 2.0 header appears in `docker-compose.yml` (taken from crAPI). There is no license file for the rest. Author: [Sandeep Kumar Naysrania](https://github.com/Naysrania18)
