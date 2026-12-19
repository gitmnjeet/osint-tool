"""phase_f_security_hardening

Revision ID: 0004_phase_f
Revises: 0003_phase_c
Create Date: 2026-12-19 18:16:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0004_phase_f'
down_revision: Union[str, Sequence[str], None] = '0003_phase_c'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema cleanly preserving all existing records."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    user_cols = {col['name'] for col in inspector.get_columns('users')} if 'users' in existing_tables else set()
    if 'users' in existing_tables and 'token_version' not in user_cols:
        with op.batch_alter_table('users', schema=None) as batch_op:
            batch_op.add_column(
                sa.Column('token_version', sa.Integer(), server_default='1', nullable=False)
            )

    if 'revoked_tokens' not in existing_tables:
        op.create_table(
            'revoked_tokens',
            sa.Column('id', sa.Integer(), nullable=False),
            sa.Column('jti', sa.String(length=64), nullable=False),
            sa.Column('user_id', sa.Integer(), nullable=True),
            sa.Column('reason', sa.String(length=64), nullable=False),
            sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(
                ['user_id'],
                ['users.id'],
                name=op.f('fk_revoked_tokens_user_id_users'),
                ondelete='CASCADE',
            ),
            sa.PrimaryKeyConstraint('id', name=op.f('pk_revoked_tokens')),
        )
        with op.batch_alter_table('revoked_tokens', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_revoked_tokens_id'), ['id'], unique=False)
            batch_op.create_index(batch_op.f('ix_revoked_tokens_jti'), ['jti'], unique=True)
            batch_op.create_index(batch_op.f('ix_revoked_tokens_user_id'), ['user_id'], unique=False)
            batch_op.create_index(batch_op.f('ix_revoked_tokens_expires_at'), ['expires_at'], unique=False)
            batch_op.create_index(batch_op.f('ix_revoked_tokens_revoked_at'), ['revoked_at'], unique=False)

    if 'rate_limit_entries' not in existing_tables:
        op.create_table(
            'rate_limit_entries',
            sa.Column('id', sa.Integer(), nullable=False),
            sa.Column('bucket_key', sa.String(length=192), nullable=False),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint('id', name=op.f('pk_rate_limit_entries')),
        )
        with op.batch_alter_table('rate_limit_entries', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_rate_limit_entries_id'), ['id'], unique=False)
            batch_op.create_index(batch_op.f('ix_rate_limit_entries_bucket_key'), ['bucket_key'], unique=False)
            batch_op.create_index(batch_op.f('ix_rate_limit_entries_created_at'), ['created_at'], unique=False)


def downgrade() -> None:
    """Downgrade Phase F tables and columns cleanly."""
    with op.batch_alter_table('rate_limit_entries', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_rate_limit_entries_created_at'))
        batch_op.drop_index(batch_op.f('ix_rate_limit_entries_bucket_key'))
        batch_op.drop_index(batch_op.f('ix_rate_limit_entries_id'))
    op.drop_table('rate_limit_entries')

    with op.batch_alter_table('revoked_tokens', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_revoked_tokens_revoked_at'))
        batch_op.drop_index(batch_op.f('ix_revoked_tokens_expires_at'))
        batch_op.drop_index(batch_op.f('ix_revoked_tokens_user_id'))
        batch_op.drop_index(batch_op.f('ix_revoked_tokens_jti'))
        batch_op.drop_index(batch_op.f('ix_revoked_tokens_id'))
    op.drop_table('revoked_tokens')

    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_column('token_version')
