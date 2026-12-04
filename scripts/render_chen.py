"""Render the CVMS core Chen ER diagram using the local Graphviz executable.

Run from any directory: python3 scripts/render_chen.py
No Python dependencies or network access are required.
"""

from html import escape
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "diagrams"

# Primary keys are read from the DDL; these are selected descriptive attributes.
ATTRIBUTES = {
    "data_source": ["source_name"],
    "import_run": ["started_at", "status"],
    "import_reject": ["reason"],
    "vulnerability": ["cve_id", "cvss_score", "severity"],
    "applicability_config": ["config_ordinal", "original_config"],
    "software": ["cpe_part", "cpe_vendor", "cpe_product"],
    "vuln_software": ["cpe_uri", "vulnerable_flag"],
    "vuln_reference": ["reference_url"],
    "reference_tag": [],
    "asset": ["asset_name", "environment"],
    "asset_software": ["installation_slot", "installed_version"],
    "asset_vulnerability": ["status", "verification_status"],
    "analyst": ["analyst_name", "email"],
    "finding_evidence": ["disposition", "source_locator"],
    "remediation": ["status", "due_date"],
    "remediation_history": ["old_status", "new_status"],
}

# Parent, relationship label, child, FK column(s). Nullability comes from DDL.
RELATIONSHIPS = [
    ("data_source", "starts", "import_run", ("source_id",)),
    ("data_source", "provides", "vulnerability", ("source_id",)),
    ("import_run", "records", "import_reject", ("run_id",)),
    ("import_run", "publishes", "vulnerability", ("last_applied_run_id", "source_id")),
    ("vulnerability", "has config", "applicability_config", ("vuln_id",)),
    ("applicability_config", "contains", "vuln_software", ("config_id",)),
    ("software", "identifies", "vuln_software", ("software_id",)),
    ("vulnerability", "cites", "vuln_reference", ("vuln_id",)),
    ("vuln_reference", "tagged with", "reference_tag", ("reference_id",)),
    ("asset", "hosts", "asset_software", ("asset_id",)),
    ("software", "installed as", "asset_software", ("software_id",)),
    ("asset", "has finding", "asset_vulnerability", ("asset_id",)),
    ("vulnerability", "detected as", "asset_vulnerability", ("vuln_id",)),
    ("asset_vulnerability", "supported by", "finding_evidence", ("asset_vuln_id",)),
    ("import_run", "traces", "finding_evidence", ("run_id",)),
    ("analyst", "reviews", "finding_evidence", ("reviewed_by",)),
    ("asset_vulnerability", "receives", "remediation", ("asset_vuln_id",)),
    ("analyst", "handles", "remediation", ("analyst_id",)),
    ("remediation", "records", "remediation_history", ("remediation_id",)),
    ("analyst", "changes", "remediation_history", ("changed_by",)),
]


def read_schema():
    """Read the project's regular CREATE TABLE blocks, not arbitrary SQL."""
    sql = (ROOT / "sql/00_schema/01_create_tables.sql").read_text()
    schema = {}
    foreign_keys = set()
    for name, body in re.findall(r"CREATE TABLE (\w+) \((.*?)\n\);", sql, re.S):
        columns = {}
        primary = []
        for line in body.splitlines():
            match = re.match(r"\s+(\w+) (NUMBER|VARCHAR2|CHAR|CLOB|TIMESTAMP|DATE)\b(.*)", line)
            if not match:
                continue
            column, _, definition = match.groups()
            columns[column] = definition
            if "PRIMARY KEY" in definition:
                primary.append(column)
            reference = re.search(r"REFERENCES (\w+)", definition)
            if reference:
                foreign_keys.add((reference[1], name, (column,)))
        composite = re.search(r"PRIMARY KEY \(([^)]+)\)", body)
        if composite:
            primary = [column.strip() for column in composite[1].split(",")]
        for columns_text, parent in re.findall(
            r"FOREIGN KEY \(([^)]+)\)\s+REFERENCES (\w+)", body
        ):
            foreign_keys.add((parent, name, tuple(c.strip() for c in columns_text.split(","))))
        schema[name] = (columns, primary)
    assert set(schema) == set(ATTRIBUTES), "Update diagram entity selections for the core DDL"
    assert foreign_keys == {(p, c, keys) for p, _, c, keys in RELATIONSHIPS}, "Update diagram relationships for the core DDL"
    return schema


def main():
    schema = read_schema()
    quote = json.dumps
    lines = [
        "digraph CVMS {",
        'graph [rankdir=LR, bgcolor="white", pad=0.5, nodesep=0.27, ranksep=1.0,',
        '       splines=spline, outputorder=edgesfirst, fontname="DejaVu Sans",',
        '       labelloc=t, labeljust=l, label=<',
        '<FONT POINT-SIZE="28"><B>CVMS | Core schema</B></FONT><BR ALIGN="LEFT"/>',
        f'<FONT POINT-SIZE="15">Chen ER diagram · {len(schema)} entities · {len(RELATIONSHIPS)} relationships</FONT><BR ALIGN="LEFT"/>',
        '<FONT POINT-SIZE="11">Rectangles: entities · Diamonds: relationships · Ovals: attributes · Underline: primary key</FONT><BR ALIGN="LEFT"/>',
        '<FONT POINT-SIZE="11">Endpoint (min,max): relationships per instance of that entity. N = many. Selected descriptive attributes shown.</FONT><BR ALIGN="LEFT"/>',
        '<FONT POINT-SIZE="11">Composite FK: VULNERABILITY (last_applied_run_id, source_id) → IMPORT_RUN (run_id, source_id).</FONT><BR ALIGN="LEFT"/>',
        '>];',
        'node [fontname="DejaVu Sans", fontsize=11, penwidth=1.3, color="#334155"];',
        'edge [dir=none, fontname="DejaVu Sans", fontsize=10, fontcolor="#334155", color="#64748b", penwidth=1.2];',
    ]
    for name, selected in ATTRIBUTES.items():
        columns, primary = schema[name]
        assert primary and all(attribute in columns for attribute in selected)
        lines.append(f'subgraph cluster_{name} {{ graph [label="", style=invis, margin=12];')
        label = name.upper().replace("_", "_\n") if len(name) > 19 else name.upper()
        lines.append(f'{name} [shape=box, style=filled, fillcolor="#e8f0fc", fontsize=12, margin="0.16,0.12", label={quote(label)}];')
        for index, attribute in enumerate(primary + selected):
            key = attribute in primary
            label = f"<U>{escape(attribute)}</U>" if key else escape(attribute)
            identifier = f"{name}_attr_{index}"
            lines.append(f'{identifier} [shape=ellipse, style=filled, fillcolor="#f8fafc", color="#94a3b8", fontsize=10, margin="0.10,0.05", label=<{label}>];')
            lines.append(f'{name} -> {identifier} [color="#a8b5c5", penwidth=0.8, weight=1];')
        lines.append("}")
    for index, (parent, label, child, foreign_key) in enumerate(RELATIONSHIPS):
        columns, primary = schema[child]
        mandatory = all(column in primary or "NOT NULL" in columns[column] for column in foreign_key)
        participation = "(1,1)" if mandatory else "(0,1)"
        identifier = f"relationship_{index}"
        label = label.replace(" ", "\n")
        lines.append(f'{identifier} [shape=diamond, style=filled, fillcolor="#fff4d6", color="#b78121", fontsize=10, margin="0.06,0.03", label={quote(label)}];')
        lines.append(f'{parent} -> {identifier} [taillabel="(0,N)", labeldistance=1.8, labelangle=25, weight=5];')
        lines.append(f'{identifier} -> {child} [headlabel="{participation}", labeldistance=1.8, labelangle=-25, weight=5];')
    lines.append("}")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    source = OUTPUT / "cvms-core-chen.dot"
    source.write_text("\n".join(lines) + "\n")
    for file_type in ("svg", "pdf", "png"):
        target = source.with_suffix("." + file_type)
        subprocess.run(["dot", f"-T{file_type}", "-Gdpi=130", str(source), "-o", str(target)], check=True)
        print(target.relative_to(ROOT))
    print(f"Validated {len(schema)} entities and {len(RELATIONSHIPS)} FK relationships against core DDL.")


if __name__ == "__main__":
    main()
