"""v4 accuracy & dependency reporting: checked validations, not-checked classes,
mapping provenance, language-specific remediation, per-package metadata & manifest line numbers.

Revision ID: 0003_v4_accuracy_and_deps
Revises: 0002_accuracy_upgrade
Create Date: 2026-12-20
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0003_v4_accuracy_and_deps"
down_revision: Union[str, None] = "0002_accuracy_upgrade"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("checked_validations", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("scans", sa.Column("not_checked_classes", sa.JSON(), nullable=False, server_default="{}"))

    op.add_column("findings", sa.Column("language_remediation", sa.JSON(), nullable=True))
    op.add_column("findings", sa.Column("mapping_provenance", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("findings", sa.Column("dependency_meta", sa.JSON(), nullable=True))

    op.add_column("dependencies", sa.Column("line_number", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("dependencies", sa.Column("unresolved_reason", sa.String(length=80), nullable=True))


def downgrade() -> None:
    op.drop_column("dependencies", "unresolved_reason")
    op.drop_column("dependencies", "line_number")
    op.drop_column("findings", "dependency_meta")
    op.drop_column("findings", "mapping_provenance")
    op.drop_column("findings", "language_remediation")
    op.drop_column("scans", "not_checked_classes")
    op.drop_column("scans", "checked_validations")
