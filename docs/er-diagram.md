# Entity relationships

The core schema is also available in Chen notation: [PNG](diagrams/cvms-core-chen.png), [SVG](diagrams/cvms-core-chen.svg), [PDF](diagrams/cvms-core-chen.pdf), and editable [Graphviz source](diagrams/cvms-core-chen.dot).

The Chen diagram includes all 16 core tables and 20 foreign-key relationships. Rectangles represent entities, diamonds represent relationships, and ovals represent attributes; primary-key attributes are underlined. Each `(min,max)` label gives the number of relationship instances in which an instance of the adjacent entity can participate. For example, an analyst handles `(0,N)` tasks and a task has `(0,1)` assigned analysts. All primary-key attributes and selected descriptive attributes are shown; the full column definitions remain in the [core DDL](../sql/00_schema/01_create_tables.sql). Staging tables and views are excluded. The publication relationship represents the last applied import run, not all historical imports.

Regenerate with `python3 scripts/render_chen.py` (requires Graphviz `dot`). The renderer checks entity coverage, foreign-key coverage, primary keys, and relationship nullability against the core DDL. Existing diagrams are preserved.

```mermaid
erDiagram
    DATA_SOURCE ||--o{ IMPORT_RUN : starts
    DATA_SOURCE ||--o{ VULNERABILITY : provides
    IMPORT_RUN ||--o{ IMPORT_REJECT : records
    IMPORT_RUN ||--o{ VULNERABILITY : loads
    VULNERABILITY ||--o{ APPLICABILITY_CONFIG : has
    APPLICABILITY_CONFIG ||--o{ VULN_SOFTWARE : contains
    SOFTWARE o|--o{ VULN_SOFTWARE : identifies
    VULNERABILITY ||--o{ VULN_REFERENCE : cites
    VULN_REFERENCE ||--o{ REFERENCE_TAG : classifies
    ASSET ||--o{ ASSET_SOFTWARE : contains
    SOFTWARE ||--o{ ASSET_SOFTWARE : installed_as
    ASSET ||--o{ ASSET_VULNERABILITY : has
    VULNERABILITY ||--o{ ASSET_VULNERABILITY : detected_as
    ASSET_VULNERABILITY ||--o{ FINDING_EVIDENCE : supported_by
    IMPORT_RUN ||--o{ FINDING_EVIDENCE : traces
    ANALYST o|--o{ FINDING_EVIDENCE : reviews
    ASSET_VULNERABILITY ||--o{ REMEDIATION : receives
    ANALYST o|--o{ REMEDIATION : handles
    REMEDIATION ||--o{ REMEDIATION_HISTORY : records
    ANALYST o|--o{ REMEDIATION_HISTORY : changes
```
