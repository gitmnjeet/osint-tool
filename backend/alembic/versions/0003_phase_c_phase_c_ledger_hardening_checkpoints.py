"""phase_c_ledger_hardening_checkpoints

Revision ID: 0003_phase_c
Revises: 0002_phase_b
Create Date: 2026-12-19 14:08:04.361036

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0003_phase_c'
down_revision: Union[str, Sequence[str], None] = '0002_phase_b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if 'evidence_checkpoints' not in existing_tables:
        op.create_table('evidence_checkpoints',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('investigation_id', sa.Integer(), nullable=False),
        sa.Column('checkpoint_uid', sa.String(length=64), nullable=False),
        sa.Column('checkpoint_format_version', sa.String(length=32), server_default='1.0', nullable=False),
        sa.Column('chain_tip_evidence_id', sa.Integer(), nullable=True),
        sa.Column('evidence_count', sa.Integer(), nullable=False),
        sa.Column('final_chain_hash', sa.String(length=64), nullable=False),
        sa.Column('checkpoint_payload', sa.JSON(), nullable=False),
        sa.Column('checkpoint_hash', sa.String(length=64), nullable=False),
        sa.Column('external_reference', sa.Text(), nullable=True),
        sa.Column('acknowledged_externally', sa.Boolean(), server_default='0', nullable=False),
        sa.Column('acknowledged_at_utc', sa.DateTime(timezone=True), nullable=True),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('last_compared_at_utc', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_compared_status', sa.String(length=32), nullable=True),
        sa.Column('created_by', sa.Integer(), nullable=False),
        sa.Column('created_at_utc', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("last_compared_status IS NULL OR last_compared_status IN ('MATCHES', 'DIFFERS', 'CANNOT_VERIFY')", name=op.f('ck_evidence_checkpoints_valid_checkpoint_comparison_status')),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], name=op.f('fk_evidence_checkpoints_created_by_users'), ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['investigation_id'], ['investigations.id'], name=op.f('fk_evidence_checkpoints_investigation_id_investigations'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_evidence_checkpoints'))
        )
        with op.batch_alter_table('evidence_checkpoints', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_checkpoint_hash'), ['checkpoint_hash'], unique=False)
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_checkpoint_uid'), ['checkpoint_uid'], unique=True)
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_created_at_utc'), ['created_at_utc'], unique=False)
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_created_by'), ['created_by'], unique=False)
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_final_chain_hash'), ['final_chain_hash'], unique=False)
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_id'), ['id'], unique=False)
            batch_op.create_index(batch_op.f('ix_evidence_checkpoints_investigation_id'), ['investigation_id'], unique=False)

    if 'osint_raw_responses' not in existing_tables:
        op.create_table('osint_raw_responses',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('osint_result_id', sa.Integer(), nullable=False),
        sa.Column('lookup_id', sa.Integer(), nullable=False),
        sa.Column('investigation_id', sa.Integer(), nullable=True),
        sa.Column('case_reference', sa.String(length=128), nullable=True),
        sa.Column('provider_name', sa.String(length=64), nullable=False),
        sa.Column('connector_name', sa.String(length=64), nullable=False),
        sa.Column('lookup_type', sa.String(length=32), nullable=False),
        sa.Column('lookup_status', sa.String(length=32), nullable=False),
        sa.Column('lookup_timestamp_utc', sa.DateTime(timezone=True), nullable=False),
        sa.Column('response_format', sa.String(length=32), nullable=False),
        sa.Column('content_type', sa.String(length=128), nullable=True),
        sa.Column('http_status_code', sa.Integer(), nullable=True),
        sa.Column('raw_body', sa.Text(), nullable=False),
        sa.Column('response_sha256', sa.String(length=64), nullable=False),
        sa.Column('original_byte_size', sa.Integer(), nullable=False),
        sa.Column('stored_byte_size', sa.Integer(), nullable=False),
        sa.Column('is_truncated', sa.Boolean(), nullable=False),
        sa.Column('request_metadata', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR', 'TIMEOUT', 'INVALID_RESPONSE')", name=op.f('ck_osint_raw_responses_valid_raw_osint_lookup_status')),
        sa.ForeignKeyConstraint(['investigation_id'], ['investigations.id'], name=op.f('fk_osint_raw_responses_investigation_id_investigations'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['lookup_id'], ['osint_lookups.id'], name=op.f('fk_osint_raw_responses_lookup_id_osint_lookups'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['osint_result_id'], ['osint_lookup_results.id'], name=op.f('fk_osint_raw_responses_osint_result_id_osint_lookup_results'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_osint_raw_responses'))
        )
        with op.batch_alter_table('osint_raw_responses', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_id'), ['id'], unique=False)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_investigation_id'), ['investigation_id'], unique=False)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_lookup_id'), ['lookup_id'], unique=False)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_lookup_status'), ['lookup_status'], unique=False)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_lookup_timestamp_utc'), ['lookup_timestamp_utc'], unique=False)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_osint_result_id'), ['osint_result_id'], unique=True)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_provider_name'), ['provider_name'], unique=False)
            batch_op.create_index(batch_op.f('ix_osint_raw_responses_response_sha256'), ['response_sha256'], unique=False)

    with op.batch_alter_table('osint_lookup_results', schema=None) as batch_op:
        try:
            batch_op.drop_constraint(op.f('ck_osint_lookup_results_valid_osint_lookup_status'), type_='check')
        except Exception:
            pass
        batch_op.create_check_constraint(
            op.f('ck_osint_lookup_results_valid_osint_lookup_status'),
            "lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR', 'TIMEOUT', 'INVALID_RESPONSE')",
        )

    existing_ev_cols = {c['name'] for c in inspector.get_columns('evidence_records')}
    with op.batch_alter_table('evidence_records', schema=None) as batch_op:
        if 'raw_response_id' not in existing_ev_cols:
            batch_op.add_column(sa.Column('raw_response_id', sa.Integer(), nullable=True))
            batch_op.create_index(batch_op.f('ix_evidence_records_raw_response_id'), ['raw_response_id'], unique=False)
            batch_op.create_foreign_key(batch_op.f('fk_evidence_records_raw_response_id_osint_raw_responses'), 'osint_raw_responses', ['raw_response_id'], ['id'], ondelete='SET NULL')
        if 'raw_response_sha256' not in existing_ev_cols:
            batch_op.add_column(sa.Column('raw_response_sha256', sa.String(length=64), nullable=True))
            batch_op.create_index(batch_op.f('ix_evidence_records_raw_response_sha256'), ['raw_response_sha256'], unique=False)
        if 'record_category' not in existing_ev_cols:
            batch_op.add_column(sa.Column('record_category', sa.String(length=32), server_default='OBSERVATION', nullable=False))
            batch_op.create_index(batch_op.f('ix_evidence_records_record_category'), ['record_category'], unique=False)
        if 'lookup_status' not in existing_ev_cols:
            batch_op.add_column(sa.Column('lookup_status', sa.String(length=32), server_default='SUCCESS', nullable=False))
            batch_op.create_index(batch_op.f('ix_evidence_records_lookup_status'), ['lookup_status'], unique=False)
        batch_op.create_check_constraint(
            op.f('ck_evidence_records_valid_evidence_record_category'),
            "record_category IN ('OBSERVATION', 'NEGATIVE_RESULT', 'FAILED_LOOKUP', 'APK_ARTIFACT')",
        )
        batch_op.create_check_constraint(
            op.f('ck_evidence_records_valid_evidence_lookup_status'),
            "lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR', 'TIMEOUT', 'INVALID_RESPONSE', 'STATIC_ARTIFACT')",
        )

    op.execute(
        sa.text(
            """
            UPDATE evidence_records
            SET record_category = CASE
                    WHEN source_name = 'APK_STATIC_ANALYSIS' THEN 'APK_ARTIFACT'
                    ELSE record_category
                END,
                lookup_status = CASE
                    WHEN source_name = 'APK_STATIC_ANALYSIS' THEN 'STATIC_ARTIFACT'
                    ELSE lookup_status
                END
            """
        )
    )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('evidence_records', schema=None) as batch_op:
        try:
            batch_op.drop_constraint(batch_op.f('ck_evidence_records_valid_evidence_lookup_status'), type_='check')
        except Exception:
            pass
        try:
            batch_op.drop_constraint(batch_op.f('ck_evidence_records_valid_evidence_record_category'), type_='check')
        except Exception:
            pass
        batch_op.drop_constraint(batch_op.f('fk_evidence_records_raw_response_id_osint_raw_responses'), type_='foreignkey')
        batch_op.drop_index(batch_op.f('ix_evidence_records_record_category'))
        batch_op.drop_index(batch_op.f('ix_evidence_records_raw_response_sha256'))
        batch_op.drop_index(batch_op.f('ix_evidence_records_raw_response_id'))
        batch_op.drop_index(batch_op.f('ix_evidence_records_lookup_status'))
        batch_op.drop_column('lookup_status')
        batch_op.drop_column('record_category')
        batch_op.drop_column('raw_response_sha256')
        batch_op.drop_column('raw_response_id')

    with op.batch_alter_table('osint_lookup_results', schema=None) as batch_op:
        try:
            batch_op.drop_constraint(op.f('ck_osint_lookup_results_valid_osint_lookup_status'), type_='check')
        except Exception:
            pass
        batch_op.create_check_constraint(
            op.f('ck_osint_lookup_results_valid_osint_lookup_status'),
            "lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR')",
        )

    with op.batch_alter_table('osint_raw_responses', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_response_sha256'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_provider_name'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_osint_result_id'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_lookup_timestamp_utc'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_lookup_status'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_lookup_id'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_investigation_id'))
        batch_op.drop_index(batch_op.f('ix_osint_raw_responses_id'))

    op.drop_table('osint_raw_responses')
    with op.batch_alter_table('evidence_checkpoints', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_investigation_id'))
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_id'))
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_final_chain_hash'))
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_created_by'))
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_created_at_utc'))
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_checkpoint_uid'))
        batch_op.drop_index(batch_op.f('ix_evidence_checkpoints_checkpoint_hash'))

    op.drop_table('evidence_checkpoints')
    # ### end Alembic commands ###
