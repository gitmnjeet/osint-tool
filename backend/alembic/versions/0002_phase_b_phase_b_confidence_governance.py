"""phase_b_confidence_governance

Revision ID: 0002_phase_b
Revises: 0001_initial
Create Date: 2026-12-19 13:46:57.766003

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0002_phase_b'
down_revision: Union[str, Sequence[str], None] = '0001_initial'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if 'correlation_review_history' not in existing_tables:
        op.create_table('correlation_review_history',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('relationship_id', sa.Integer(), nullable=False),
        sa.Column('investigation_id', sa.Integer(), nullable=False),
        sa.Column('reviewer_id', sa.Integer(), nullable=False),
        sa.Column('previous_review_status', sa.String(length=32), nullable=False),
        sa.Column('new_review_status', sa.String(length=32), nullable=False),
        sa.Column('previous_confidence_label', sa.String(length=32), nullable=False),
        sa.Column('new_confidence_label', sa.String(length=32), nullable=False),
        sa.Column('calculated_confidence_label', sa.String(length=32), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('supporting_evidence_ids', sa.JSON(), nullable=False),
        sa.Column('reviewed_at_utc', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("calculated_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')", name=op.f('ck_correlation_review_history_valid_history_calc_confidence_label')),
        sa.CheckConstraint("new_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')", name=op.f('ck_correlation_review_history_valid_history_new_confidence_label')),
        sa.CheckConstraint("new_review_status IN ('PENDING_REVIEW', 'CONFIRMED', 'DISMISSED_FALSE_LINK', 'NEEDS_CORROBORATION')", name=op.f('ck_correlation_review_history_valid_history_new_review_status')),
        sa.CheckConstraint("previous_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')", name=op.f('ck_correlation_review_history_valid_history_prev_confidence_label')),
        sa.CheckConstraint("previous_review_status IN ('PENDING_REVIEW', 'CONFIRMED', 'DISMISSED_FALSE_LINK', 'NEEDS_CORROBORATION')", name=op.f('ck_correlation_review_history_valid_history_prev_review_status')),
        sa.ForeignKeyConstraint(['investigation_id'], ['investigations.id'], name=op.f('fk_correlation_review_history_investigation_id_investigations'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['relationship_id'], ['correlation_relationships.id'], name=op.f('fk_correlation_review_history_relationship_id_correlation_relationships'), ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['reviewer_id'], ['users.id'], name=op.f('fk_correlation_review_history_reviewer_id_users'), ondelete='RESTRICT'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_correlation_review_history'))
        )
        with op.batch_alter_table('correlation_review_history', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_correlation_review_history_id'), ['id'], unique=False)
            batch_op.create_index(batch_op.f('ix_correlation_review_history_investigation_id'), ['investigation_id'], unique=False)
            batch_op.create_index(batch_op.f('ix_correlation_review_history_new_review_status'), ['new_review_status'], unique=False)
            batch_op.create_index(batch_op.f('ix_correlation_review_history_relationship_id'), ['relationship_id'], unique=False)
            batch_op.create_index(batch_op.f('ix_correlation_review_history_reviewed_at_utc'), ['reviewed_at_utc'], unique=False)
            batch_op.create_index(batch_op.f('ix_correlation_review_history_reviewer_id'), ['reviewer_id'], unique=False)

    with op.batch_alter_table('correlation_relationships', schema=None) as batch_op:
        batch_op.add_column(sa.Column('confidence_label', sa.String(length=32), server_default='UNVERIFIED_LEAD', nullable=False))
        batch_op.add_column(sa.Column('effective_confidence_label', sa.String(length=32), server_default='UNVERIFIED_LEAD', nullable=False))
        batch_op.add_column(sa.Column('confidence_explanation', sa.JSON(), server_default='[]', nullable=False))
        batch_op.add_column(sa.Column('source_reliability_category', sa.String(length=64), server_default='UNCLASSIFIED', nullable=False))
        batch_op.add_column(sa.Column('freshness_status', sa.String(length=32), server_default='UNKNOWN', nullable=False))
        batch_op.add_column(sa.Column('corroboration_count', sa.Integer(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('conflict_status', sa.String(length=32), server_default='NO_CONFLICT', nullable=False))
        batch_op.add_column(sa.Column('evaluated_at_utc', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index(batch_op.f('ix_correlation_relationships_confidence_label'), ['confidence_label'], unique=False)
        batch_op.create_index(batch_op.f('ix_correlation_relationships_conflict_status'), ['conflict_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_correlation_relationships_effective_confidence_label'), ['effective_confidence_label'], unique=False)
        batch_op.create_index(batch_op.f('ix_correlation_relationships_freshness_status'), ['freshness_status'], unique=False)
        batch_op.create_check_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_confidence_label'),
            "confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
        )
        batch_op.create_check_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_effective_confidence_label'),
            "effective_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
        )
        batch_op.create_check_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_freshness_status'),
            "freshness_status IN ('FRESH', 'AGING', 'STALE', 'UNKNOWN')",
        )
        batch_op.create_check_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_conflict_status'),
            "conflict_status IN ('NO_CONFLICT', 'CONFLICT_DETECTED', 'INCOMPLETE_DATA')",
        )

    op.execute(
        sa.text(
            """
            UPDATE correlation_relationships
            SET confidence_label = CASE
                    WHEN confidence = 'HIGH' THEN 'MATCHING_INDICATOR'
                    ELSE 'UNVERIFIED_LEAD'
                END,
                effective_confidence_label = CASE
                    WHEN review_status = 'CONFIRMED' THEN 'VERIFIED'
                    WHEN confidence = 'HIGH' THEN 'MATCHING_INDICATOR'
                    ELSE 'UNVERIFIED_LEAD'
                END,
                evaluated_at_utc = COALESCE(evaluated_at_utc, updated_at, created_at)
            """
        )
    )

    # ### end Alembic commands ###


def downgrade() -> None:
    """Downgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    with op.batch_alter_table('correlation_relationships', schema=None) as batch_op:
        batch_op.drop_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_conflict_status'),
            type_='check',
        )
        batch_op.drop_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_freshness_status'),
            type_='check',
        )
        batch_op.drop_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_effective_confidence_label'),
            type_='check',
        )
        batch_op.drop_constraint(
            batch_op.f('ck_correlation_relationships_valid_correlation_confidence_label'),
            type_='check',
        )
        batch_op.drop_index(batch_op.f('ix_correlation_relationships_freshness_status'))
        batch_op.drop_index(batch_op.f('ix_correlation_relationships_effective_confidence_label'))
        batch_op.drop_index(batch_op.f('ix_correlation_relationships_conflict_status'))
        batch_op.drop_index(batch_op.f('ix_correlation_relationships_confidence_label'))
        batch_op.drop_column('evaluated_at_utc')
        batch_op.drop_column('conflict_status')
        batch_op.drop_column('corroboration_count')
        batch_op.drop_column('freshness_status')
        batch_op.drop_column('source_reliability_category')
        batch_op.drop_column('confidence_explanation')
        batch_op.drop_column('effective_confidence_label')
        batch_op.drop_column('confidence_label')

    with op.batch_alter_table('correlation_review_history', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_correlation_review_history_reviewer_id'))
        batch_op.drop_index(batch_op.f('ix_correlation_review_history_reviewed_at_utc'))
        batch_op.drop_index(batch_op.f('ix_correlation_review_history_relationship_id'))
        batch_op.drop_index(batch_op.f('ix_correlation_review_history_new_review_status'))
        batch_op.drop_index(batch_op.f('ix_correlation_review_history_investigation_id'))
        batch_op.drop_index(batch_op.f('ix_correlation_review_history_id'))

    op.drop_table('correlation_review_history')
    # ### end Alembic commands ###
