# Run CVMS on Windows or Linux

CVMS's backend is Oracle 11g XE. Docker runs the database, and the included SQL*Plus terminal lets you query tables directly. Python prepares the bundled CVE sample; the loader container imports it. Each person can run their own copy with the same sample data.

## Requirements

- An Intel/AMD x86-64 computer: the configured Oracle 11g image targets this architecture.
- Git and Python 3 (the project uses Python 3.12 in its loader).
- Linux: Docker Engine with the Docker Compose v2 plugin, with the daemon running.
- Windows: Docker Desktop configured for Linux containers using its WSL 2 backend, with Docker Desktop running. Run the Windows commands below in PowerShell.

Check `docker compose version` and `docker info` in your terminal before continuing. On Linux, if Docker reports socket permission denied and you normally use `sudo` to administer Docker, prefix the Docker commands in this guide with `sudo`.

The first setup needs internet access to download the repository, container images, and loader dependencies. The bundled CVE sample does not need an NVD API key or a live NVD request. Once installed and loaded, you can restart Oracle and run SQL offline.

## 1. Get the project and configure passwords

On either system, clone the repository and enter its directory:

```text
git clone https://github.com/SpitFiyah/CVMS.git
cd CVMS
```

If you already have the project, open a terminal in that existing folder instead. Do not overwrite an existing `.env`.

Linux, first setup only:

```bash
cp -i .env.example .env
nano .env
```

Windows PowerShell, first setup only:

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Fill in `CVMS_DB_ADMIN_PASSWORD` and `ORACLE_PASSWORD` with two different passwords. For this walkthrough, use letters and digits without spaces or quotes. Keep `ORACLE_USER=cvms_dev` and `ORACLE_DSN=127.0.0.1:1521/XE`. The password for querying project tables is **`ORACLE_PASSWORD`**, not the admin password. Each person sets their own passwords; do not share your `.env`.

## 2. Start Oracle

These commands work in both PowerShell and Bash, from the project directory:

```text
docker compose up -d --wait oracle
docker compose ps
```

Wait for `oracle` to report `healthy`. First startup can take several minutes. If startup fails, inspect `docker compose logs --tail 100 oracle` before continuing.

## 3. Open SQL*Plus and check the existing database

Run this in your terminal:

```text
docker compose exec -e SQLPATH=/workspace/scripts oracle sqlplus /nolog
```

At the `SQL>` prompt, enter:

```sql
CONNECT cvms_dev
```

Enter your `ORACLE_PASSWORD` when prompted; password input is hidden. If you chose a different `ORACLE_USER`, substitute that username. After `Connected.`, run:

```sql
SHOW USER
SELECT table_name FROM user_tables ORDER BY table_name;
```

If CVMS tables already exist, **skip the schema installation below**. You can start querying immediately. An existing database may already contain more than the five bundled CVEs. For a database previously used for live imports, inspect its data before importing an older demo snapshot: the fictional seed requires a specific reviewed CVE revision.

## 4. First-time setup: install and populate an empty database

Only if the previous query showed no tables, run these commands **inside SQL*Plus**:

```sql
@/workspace/sql/install_schema.sql
@/workspace/sql/03_seed_data/01_seed_source.sql
EXIT
```

The SQL files are already mounted inside the container. The installer creates the tables, views, procedures, sequences, and triggers. If SQL*Plus exits with an error, resolve it before continuing; Oracle DDL can leave a partially installed schema.

Now back in your host terminal, prepare the bundled sample. Run the command for your OS:

Linux:

```bash
python3 -m etl.normalizer data/processed/showcase --snapshot data/samples/nvd-five-records.json
```

Windows PowerShell:

```powershell
py -3 -m etl.normalizer data/processed/showcase --snapshot data/samples/nvd-five-records.json
```

If Windows has `python` instead of `py`, verify `python --version` reports Python 3 and substitute `python`. The normalizer requires a new output directory. If this batch already exists and was created successfully, reuse it for the import rather than rerunning normalization.

Import the sample on either OS:

```text
docker compose run --rm --build loader data/processed/showcase
```

On a fresh database, expect five accepted, zero rejected, and five applied. After a successful import, reopen SQL*Plus using step 3, connect, then run:

```sql
@/workspace/sql/03_seed_data/02_seed_fictional_demo.sql
@/workspace/scripts/showcase.sql
```

The fresh demo should have **5 CVEs, 8 assets, 3 analysts, 2 findings, and 2 remediation tasks**. These are authentic archived CVE records linked to fictional inventory. Some optional tables and some filtered reports can be empty.

## 5. Run your own queries

Use `SELECT * FROM table_name;` — the `FROM` keyword is required. For example:

```sql
SELECT * FROM asset;
SELECT * FROM analyst;
SELECT * FROM vulnerability;
SELECT * FROM remediation;

DESC vulnerability

SELECT cve_id, severity, cvss_score
FROM vulnerability
ORDER BY cvss_score DESC NULLS LAST;

SELECT * FROM v_asset_risk_summary;
```

SQL statements end in `;`. SQL*Plus commands such as `DESC`, `SHOW USER`, and `EXIT` do not need it. To limit output in Oracle 11g, use `SELECT * FROM vulnerability WHERE ROWNUM <= 10;`.

For a presentation, run `@/workspace/scripts/showcase.sql`. It lists tables, shows row counts, CVEs, inventory, findings, analyst assignments, and import history without changing data. Run it again whenever needed. For wide output, select specific columns or adjust `SET LINESIZE 200`. If the formatting profile did not load, run `@/workspace/scripts/login.sql`.

More examples are in [the SQL console guide](sql-console-guide.md) and `sql/05_queries/`. Those query suites include substitution prompts: run `SET DEFINE ON` before using them in a session where you ran the schema installer, which sets substitution off.

## Optional: query in a graphical SQL client

An Oracle-compatible client such as Oracle SQL Developer can connect to the same database while the container is running. Use these settings in a basic connection:

| Setting | Value |
| --- | --- |
| Hostname | `127.0.0.1` |
| Port | `1521` |
| Service name | `XE` |
| Username | `cvms_dev` (or your `ORACLE_USER`) |
| Password | Your `ORACLE_PASSWORD` |
| Role | Default |

Choose **Service name**, enter `XE`, test the connection, and open a SQL worksheet. Execute the same `SELECT` statements there to see results in a table grid. SQL*Plus-specific commands depend on the client's script support.

These settings assume the client and Docker run on the same computer. The Compose file binds Oracle to loopback only; each friend should run their own local instance. No host Oracle server installation is needed for the Docker setup.

## Stop and resume

At the SQL prompt, use `EXIT` to return to the terminal. Stop the database with:

```text
docker compose down
```

This keeps the database in its named volume. Do not add `-v`: that deletes the stored database. Next time, run step 2, open SQL*Plus with step 3, and query. Do not reinstall the schema or reload the sample every time.

Keep using the same project folder name: Compose derives its default project and volume names from it. Renaming the folder or changing the Compose project name can select a different volume.

## Common problems

| Symptom | What to check |
| --- | --- |
| Docker is unavailable | Start Docker Desktop/Engine; check `docker info`. |
| Windows reports no matching platform | Use Linux containers on an x86-64 system for the configured image. |
| Port 1521 is already allocated | Another local Oracle/container may be using it. Stop that instance if appropriate, or change the host port in Compose and use that port in your GUI connection. |
| `ORA-01017` | Use the application username and password. Editing `.env` does not reset credentials in an already initialized volume. |
| `ORA-00942` | Check `SHOW USER` and `user_tables`; connect as the application user and verify schema installation. |
| `ORA-00955` during installation | Objects already exist. Stop and inspect the schema rather than rerunning the installer blindly. |
| No rows in `asset` or `remediation` | On a fresh setup, import the bundled snapshot and then run the fictional seed. |
| `ORA-20030` from the fictional seed | The required reviewed snapshot revision is missing or has been superseded. Use a separate fresh demo database for a repeatable showcase. |
| `FileExistsError` from normalization | Reuse the completed batch or choose a new output path and pass that same path to the loader. |

If sharing a ZIP instead of using Git, include the project source, `data/samples`, this guide, and `scripts/showcase.sql`. Exclude `.env`, credentials, and local generated batches. If these new guide/script files have not been pushed, a fresh Git clone will not include them yet; the individual SQL queries above still work.
