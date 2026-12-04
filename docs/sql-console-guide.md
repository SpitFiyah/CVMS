# SQL Console & Practical Database Guide

This guide walks through starting the CVMS Oracle 11g XE database, opening an interactive SQL*Plus console, exploring the schema and data dictionary, and running practical queries and PL/SQL workflows where the relational database provides immediate operational value.

---

## 1. Starting the Project and Opening the SQL Console

### 1.1 Prerequisites & Environment

Ensure `.env` exists in the repository root (copy from `.env.example` if needed) with `CVMS_DB_ADMIN_PASSWORD`, `ORACLE_USER` (`cvms_dev`), `ORACLE_PASSWORD`, and `ORACLE_DSN` (`127.0.0.1:1521/XE`).

> [!NOTE]
> If your user is not in the `docker` group and Docker returns `permission denied` on `/var/run/docker.sock`, prefix the `docker compose` commands below with `sudo`.

### 1.2 Start Oracle

```bash
docker compose up -d --wait oracle
docker compose ps
```

Wait until the `oracle` container reports `healthy`.

### 1.3 First-Time Schema & Sample Data Setup (Empty Database Only)

If you are starting from a fresh volume, install the schema, load the bundled 5-CVE NVD sample, and seed the fictional inventory/remediation demo:

```bash
cvms_sql() (
  set -o pipefail
  python3 scripts/expand_sql.py "$@" |
    docker compose exec -T oracle sh -ec '
      {
        printf "%s\n" "whenever sqlerror exit sql.sqlcode rollback" "set define off"
        printf "connect %s/\"%s\"@//127.0.0.1:1521/XE\n" "$APP_USER" "$APP_USER_PASSWORD"
        cat
        printf "\nexit success\n"
      } | sqlplus -s -L /nolog
    '
)

# 1. Install tables, sequences, staging tables, views, procedures, triggers, and data sources
cvms_sql sql/install_schema.sql sql/03_seed_data/01_seed_source.sql

# 2. Normalize and load the bundled 5-CVE NVD sample
python3 -m etl.normalizer data/processed/demo --snapshot data/samples/nvd-five-records.json
docker compose run --rm --build loader data/processed/demo

# 3. Seed fictional assets, analysts, verified findings, and remediation tasks
cvms_sql sql/03_seed_data/02_seed_fictional_demo.sql
```

On subsequent restarts, skip those three steps and simply run `docker compose up -d --wait oracle`.

### 1.4 Open the Interactive SQL*Plus Console

```bash
docker compose exec -e SQLPATH=/workspace/scripts oracle sqlplus /nolog
```

At the `SQL>` prompt, connect as the application user (enter `ORACLE_PASSWORD` from `.env` when prompted):

```sql
CONNECT cvms_dev
```

If formatting from [`scripts/login.sql`](../scripts/login.sql) did not auto-load, run:

```sql
@/workspace/scripts/login.sql
```

Useful SQL*Plus session settings for wide tables:

```sql
SET LINESIZE 160
SET PAGESIZE 100
SET WRAP OFF
```

Type `EXIT` to leave SQL*Plus. To stop the database container while keeping data in the `oracle-data` volume:

```bash
docker compose down
```

---

## 2. Exploring the Database Structure & Schema

Use Oracle's data dictionary views to inspect the schema without leaving the console.

### 2.1 List All Tables, Views, and PL/SQL Objects

```sql
SHOW USER

SELECT object_type, object_name, status
FROM user_objects
WHERE object_type IN ('TABLE', 'VIEW', 'PROCEDURE', 'PACKAGE', 'TRIGGER', 'SEQUENCE')
ORDER BY object_type, object_name;
```

### 2.2 Inspect Table Columns, Constraints, and Indexes

```sql
-- Quick column layout of any table or view
DESC vulnerability
DESC v_asset_risk_summary

-- Inspect check, primary, unique, and foreign-key constraints
SELECT table_name, constraint_name, constraint_type, status
FROM user_constraints
WHERE table_name IN ('IMPORT_RUN', 'VULNERABILITY', 'ASSET_VULNERABILITY', 'REMEDIATION')
ORDER BY table_name, constraint_type, constraint_name;

-- Inspect indexes and indexed columns
SELECT index_name, table_name, column_name, column_position
FROM user_ind_columns
ORDER BY table_name, index_name, column_position;
```

### 2.3 Row Counts Across Core & Staging Tables

```sql
SELECT 'DATA_SOURCE' AS table_name, COUNT(*) AS rows_count FROM data_source
UNION ALL SELECT 'IMPORT_RUN', COUNT(*) FROM import_run
UNION ALL SELECT 'IMPORT_REJECT', COUNT(*) FROM import_reject
UNION ALL SELECT 'VULNERABILITY', COUNT(*) FROM vulnerability
UNION ALL SELECT 'APPLICABILITY_CONFIG', COUNT(*) FROM applicability_config
UNION ALL SELECT 'SOFTWARE', COUNT(*) FROM software
UNION ALL SELECT 'VULN_SOFTWARE', COUNT(*) FROM vuln_software
UNION ALL SELECT 'VULN_REFERENCE', COUNT(*) FROM vuln_reference
UNION ALL SELECT 'ASSET', COUNT(*) FROM asset
UNION ALL SELECT 'ASSET_SOFTWARE', COUNT(*) FROM asset_software
UNION ALL SELECT 'ASSET_VULNERABILITY', COUNT(*) FROM asset_vulnerability
UNION ALL SELECT 'FINDING_EVIDENCE', COUNT(*) FROM finding_evidence
UNION ALL SELECT 'ANALYST', COUNT(*) FROM analyst
UNION ALL SELECT 'REMEDIATION', COUNT(*) FROM remediation
UNION ALL SELECT 'REMEDIATION_HISTORY', COUNT(*) FROM remediation_history;
```

---

## 3. Showcasing Usage & Data Lineage

### 3.1 Audit ETL Runs and Idempotent Replays

Every NVD import batch is tracked in `import_run` with retrieved, accepted, rejected, and applied counts:

```sql
SELECT r.run_id,
       s.source_name,
       r.status,
       r.retrieved_count,
       r.accepted_count,
       r.rejected_count,
       r.applied_count,
       TO_CHAR(r.started_at, 'YYYY-MM-DD HH24:MI:SS') AS started_utc,
       r.manifest_locator
FROM import_run r
JOIN data_source s ON s.source_id = r.source_id
ORDER BY r.run_id;
```

If any rows were rejected during validation, inspect `import_reject`:

```sql
SELECT run_id, row_locator, external_id, reason
FROM import_reject
ORDER BY run_id, row_locator;
```

### 3.2 Inspect Published CVEs and Their Revision Lineage

```sql
SELECT v.cve_id,
       v.cvss_version,
       v.cvss_score,
       v.severity,
       v.nvd_status,
       v.last_applied_run_id,
       SUBSTR(v.revision_hash, 1, 12) AS rev_prefix
FROM vulnerability v
ORDER BY v.cvss_score DESC NULLS LAST, v.cve_id;
```

### 3.3 Explore Affected Software (CPEs) and Version Ranges

```sql
SELECT v.cve_id,
       s.cpe_part,
       s.cpe_vendor,
       s.cpe_product,
       vs.vulnerable_flag,
       vs.version_start_incl,
       vs.version_end_incl,
       vs.version_end_excl,
       vs.cpe_uri
FROM vulnerability v
JOIN applicability_config ac ON ac.vuln_id = v.vuln_id
JOIN vuln_software vs ON vs.config_id = ac.config_id
LEFT JOIN software s ON s.software_id = vs.software_id
ORDER BY v.cve_id, ac.config_ordinal, vs.criterion_path;
```

### 3.4 Explore Reference Links and Tags

```sql
SELECT v.cve_id,
       vr.reference_source,
       vr.reference_url,
       LISTAGG(rt.tag, ', ') WITHIN GROUP (ORDER BY rt.tag) AS tags
FROM vulnerability v
JOIN vuln_reference vr ON vr.vuln_id = v.vuln_id
LEFT JOIN reference_tag rt ON rt.reference_id = vr.reference_id
GROUP BY v.cve_id, vr.reference_source, vr.reference_url
ORDER BY v.cve_id, vr.reference_source;
```

---

## 4. Practical Applications Where the Database Excels

Unlike flat JSON feeds or spreadsheets, CVMS connects **public NVD disclosures** to **internal inventory**, **evidence-backed verification**, and **enforced remediation workflows**.

### 4.1 Asset Exposure Matching (Inventory vs. CVE Criteria)

Automatically identify which internal assets have installed software matching known vulnerable products—even before a finding is manually triaged:

```sql
SELECT a.asset_name,
       a.environment,
       a.department,
       s.cpe_vendor,
       s.cpe_product,
       asw.installed_version,
       v.cve_id,
       v.severity,
       v.cvss_score,
       CASE WHEN av.asset_vuln_id IS NOT NULL THEN av.status ELSE 'UNTRIAGED' END AS finding_state
FROM asset a
JOIN asset_software asw ON asw.asset_id = a.asset_id
JOIN software s ON s.software_id = asw.software_id
JOIN vuln_software vs ON vs.software_id = s.software_id AND vs.vulnerable_flag = 'Y'
JOIN applicability_config ac ON ac.config_id = vs.config_id
JOIN vulnerability v ON v.vuln_id = ac.vuln_id
LEFT JOIN asset_vulnerability av ON av.asset_id = a.asset_id AND av.vuln_id = v.vuln_id
ORDER BY v.cvss_score DESC NULLS LAST, a.environment, a.asset_name;
```

### 4.2 Executive Risk & Unresolved Exposure Views

Query pre-built views for instant risk posture across assets:

```sql
-- Per-asset risk posture (findings, critical/high counts, pending reviews, overdue tasks)
SELECT asset_name,
       environment,
       total_findings,
       critical_findings,
       high_findings,
       unresolved_findings,
       pending_review,
       open_tasks,
       overdue_tasks
FROM v_asset_risk_summary
ORDER BY unresolved_findings DESC, critical_findings DESC, asset_name;

-- All open/in-progress findings in production
SELECT asset_name, cve_id, severity, cvss_score, status, verification_status
FROM v_unresolved_vulnerabilities
WHERE environment = 'PRODUCTION'
ORDER BY cvss_score DESC NULLS LAST, asset_name;
```

You can also invoke the stored procedure `generate_asset_risk_summary` from SQL*Plus using a `REFCURSOR` bind variable:

```sql
VARIABLE rc REFCURSOR
EXEC generate_asset_risk_summary(1, :rc)
PRINT rc
```

### 4.3 Evidence & Audit Trail for Findings

Trace *why* a finding was marked `VERIFIED` or `REFUTED`, which analyst reviewed it, and the exact NVD import run and JSON locator that served as evidence:

```sql
SELECT a.asset_name,
       v.cve_id,
       av.status AS finding_status,
       av.verification_status,
       fe.disposition,
       an.analyst_name AS reviewed_by,
       fe.run_id,
       fe.source_locator,
       fe.explanation
FROM asset_vulnerability av
JOIN asset a ON a.asset_id = av.asset_id
JOIN vulnerability v ON v.vuln_id = av.vuln_id
JOIN finding_evidence fe ON fe.asset_vuln_id = av.asset_vuln_id
LEFT JOIN analyst an ON an.analyst_id = fe.reviewed_by
ORDER BY a.asset_name, v.cve_id, fe.reviewed_at;
```

### 4.4 Enforced Remediation Workflow & Automatic Audit History

The database enforces valid status transitions (`PENDING` -> `IN_PROGRESS`/`BLOCKED`, `IN_PROGRESS` -> `BLOCKED`/`COMPLETED`, `BLOCKED` -> `IN_PROGRESS`) via `update_remediation_status` and automatically logs every transition in `remediation_history` using the `au_remediation_history` trigger.

```sql
-- 1. Check current remediation tasks and analyst workload
SELECT remediation_id, cve_id, analyst_name, status, assigned_date, due_date, is_overdue
FROM v_remediation_summary
ORDER BY remediation_id;

SELECT analyst_name, assigned_tasks, open_tasks, overdue_tasks
FROM v_analyst_workload
ORDER BY open_tasks DESC, analyst_name;
```

```sql
-- 2. Reassign or transition a task via PL/SQL (using existing IDs from above)
EXEC assign_analyst(1, 2)
EXEC update_remediation_status(1, 'IN_PROGRESS', 2, 'Patch scheduled for maintenance window')
COMMIT;
```

```sql
-- 3. Inspect the automatically recorded audit trail
SELECT h.history_id,
       h.remediation_id,
       h.old_status,
       h.new_status,
       an.analyst_name AS changed_by,
       TO_CHAR(h.changed_at, 'YYYY-MM-DD HH24:MI:SS') AS changed_utc,
       h.remarks
FROM remediation_history h
LEFT JOIN analyst an ON an.analyst_id = h.changed_by
ORDER BY h.remediation_id, h.changed_at;
```

### 4.5 Pre-Built Analytical Query Suites

The repository also includes categorized query scripts in `sql/05_queries/`:

- [`sql/05_queries/01_basic_queries.sql`](../sql/05_queries/01_basic_queries.sql) — Basic filtering and sorting
- [`sql/05_queries/02_join_queries.sql`](../sql/05_queries/02_join_queries.sql) — Multi-table joins across CVEs, software, and findings
- [`sql/05_queries/03_aggregate_queries.sql`](../sql/05_queries/03_aggregate_queries.sql) — Vendor CVSS averages, department completion rates
- [`sql/05_queries/04_subquery_queries.sql`](../sql/05_queries/04_subquery_queries.sql) — Correlated subqueries and existence checks
- [`sql/05_queries/05_advanced_queries.sql`](../sql/05_queries/05_advanced_queries.sql) — Window functions (`DENSE_RANK`), portfolio KPIs, and overdue tracking
