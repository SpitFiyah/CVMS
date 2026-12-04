-- Read-only showcase. Run after connecting as the CVMS application user.
SET LINESIZE 180
SET PAGESIZE 100
SET NULL '-'
COLUMN table_name FORMAT A28
COLUMN asset_name FORMAT A22
COLUMN analyst_name FORMAT A20
COLUMN cve_id FORMAT A20
COLUMN severity FORMAT A10
COLUMN environment FORMAT A12
COLUMN department FORMAT A14
COLUMN status FORMAT A14
COLUMN verification_status FORMAT A19

PROMPT === Connected schema and tables ===
SHOW USER
SELECT table_name FROM user_tables ORDER BY table_name;

PROMPT === Demo row counts (fresh demo: 5, 8, 3, 2, 2) ===
SELECT 'VULNERABILITY' AS table_name, COUNT(*) AS row_count FROM vulnerability
UNION ALL SELECT 'ASSET', COUNT(*) FROM asset
UNION ALL SELECT 'ANALYST', COUNT(*) FROM analyst
UNION ALL SELECT 'ASSET_VULNERABILITY', COUNT(*) FROM asset_vulnerability
UNION ALL SELECT 'REMEDIATION', COUNT(*) FROM remediation;

PROMPT === CVEs and severity ===
SELECT cve_id, cvss_score, severity
FROM vulnerability
ORDER BY cvss_score DESC NULLS LAST, cve_id;

PROMPT === Fictional inventory ===
SELECT asset_id, asset_name, environment, department
FROM asset ORDER BY asset_id;

PROMPT === Findings linked to assets and CVEs ===
SELECT asset_name, cve_id, severity, status, verification_status
FROM v_unresolved_vulnerabilities
ORDER BY asset_name, cve_id;

PROMPT === Remediation assignments ===
SELECT remediation_id, cve_id, analyst_name, status,
       TO_CHAR(due_date, 'YYYY-MM-DD') AS due_date
FROM v_remediation_summary ORDER BY remediation_id;

PROMPT === Asset risk summary ===
SELECT asset_name, total_findings, unresolved_findings, open_tasks
FROM v_asset_risk_summary ORDER BY asset_name;

PROMPT === Import audit trail ===
SELECT run_id, status, accepted_count, rejected_count, applied_count
FROM import_run ORDER BY run_id;
