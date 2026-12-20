"""Accuracy upgrade: tool statuses, severity rationale, taint traces, suppression table.

Revision ID: 0002_accuracy_upgrade
Revises: 0001_initial
Create Date: 2026-12-19
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_accuracy_upgrade"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("tool_statuses", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("scans", sa.Column("partial_reason", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("risk_level", sa.String(length=20), nullable=True))
    op.add_column("scans", sa.Column("risk_grade", sa.String(length=4), nullable=True))

    op.add_column("findings", sa.Column("rule_ids", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("findings", sa.Column("detecting_tools", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("findings", sa.Column("evidence_context", sa.Text(), nullable=False, server_default=""))
    op.add_column("findings", sa.Column("severity_reason", sa.Text(), nullable=False, server_default=""))
    op.add_column("findings", sa.Column("impact_class", sa.String(length=64), nullable=False, server_default="insecure_config"))
    op.add_column("findings", sa.Column("dataflow_trace", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("findings", sa.Column("related_notes", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("findings", sa.Column("beginner_explanation", sa.Text(), nullable=False, server_default=""))
    op.add_column("findings", sa.Column("code_examples", sa.JSON(), nullable=False, server_default="{}"))
    op.add_column("findings", sa.Column("status", sa.String(length=24), nullable=False, server_default="open"))
    op.add_column("findings", sa.Column("suppression_reason", sa.Text(), nullable=True))
    op.add_column("findings", sa.Column("group_key", sa.String(length=120), nullable=False, server_default=""))

    op.create_table(
        "suppressed_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=160), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_suppressed_project_fp", "suppressed_findings", ["project_id", "fingerprint"])
    op.create_index("ix_suppressed_findings_project_id", "suppressed_findings", ["project_id"])
    op.create_index("ix_suppressed_findings_user_id", "suppressed_findings", ["user_id"])
    op.create_index("ix_suppressed_findings_fingerprint", "suppressed_findings", ["fingerprint"])


def downgrade() -> None:
    op.drop_table("suppressed_findings")
    for col in (
        "group_key", "suppression_reason", "status", "code_examples",
        "beginner_explanation", "related_notes", "dataflow_trace",
        "impact_class", "severity_reason", "evidence_context",
        "detecting_tools", "rule_ids",
    ):
        op.drop_column("findings", col)
    for col in ("risk_grade", "risk_level", "partial_reason", "tool_statuses"):
        op.drop_column("scans", col)
