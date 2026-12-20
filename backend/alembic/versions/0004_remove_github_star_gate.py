"""Remove GitHub star columns from users; keep only self-confirmed LinkedIn step.

Revision ID: 0004_remove_github_star_gate
Revises: 0003_v4_accuracy_and_deps
Create Date: 2026-12-20
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004_remove_github_star_gate"
down_revision: Union[str, None] = "0003_v4_accuracy_and_deps"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("starred_verified_at")
        batch_op.drop_column("last_star_check_at")
        batch_op.drop_column("star_status")


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("starred_verified_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("last_star_check_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column("star_status", sa.String(length=20), nullable=False, server_default="unknown")
        )
