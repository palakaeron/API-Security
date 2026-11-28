"""Add audit fields to the remediation table.

Adds ``notes`` (nullable text), ``created_at`` (non-null, server-generated
timestamp), and ``updated_at`` (non-null, server-generated default, updated
by the application layer on every write).

Revision ID: 0010_remediation_audit_fields
Revises: 0009_user_auth_foundation
"""

import sqlalchemy as sa
from alembic import op

revision = "0010_remediation_audit_fields"
down_revision = "0009_user_auth_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # SQLite does not permit ADD COLUMN with a non-constant default for
    # NOT NULL columns.  Batch recreation rebuilds the table safely and
    # backfills existing rows via the server defaults.
    with op.batch_alter_table("remediation", recreate="always") as batch:
        batch.add_column(sa.Column("notes", sa.Text(), nullable=True))
        batch.add_column(
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("CURRENT_TIMESTAMP"),
            )
        )
        batch.add_column(
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("CURRENT_TIMESTAMP"),
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("remediation", recreate="always") as batch:
        batch.drop_column("updated_at")
        batch.drop_column("created_at")
        batch.drop_column("notes")
