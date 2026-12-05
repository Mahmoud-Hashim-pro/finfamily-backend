"""safety_constraints_and_backfill

Revision ID: 0004_safety_constraints
Revises: 0003_mission_proof
Create Date: 2026-10-23 20:00:00.000000

Forward-only, idempotent migration:
1. Backfills NULL financial values in wallets, missions, savings_goals, and card_purchases.
2. Enforces non-negative monetary amount constraints across financial tables.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0004_safety_constraints'
down_revision: Union[str, None] = '0003_mission_proof'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    required_target_tables = {'wallets', 'missions', 'savings_goals', 'card_purchases'}
    missing = required_target_tables - existing_tables
    if missing:
        raise RuntimeError(
            f"Alembic migration 0004_safety_constraints aborted: Prerequisite table(s) {sorted(list(missing))} "
            f"do not exist. Cannot apply forward migration to an incomplete schema."
        )

    # 1. Backfill NULL values safely
    # Note: wallets.monthly_limit is intentionally NOT backfilled because NULL means unlimited!
    op.execute(sa.text("UPDATE wallets SET balance = 0.00 WHERE balance IS NULL"))
    op.execute(sa.text("UPDATE wallets SET savings_balance = 0.00 WHERE savings_balance IS NULL"))
    op.execute(sa.text("UPDATE wallets SET card_status = 'active' WHERE card_status IS NULL"))

    op.execute(sa.text("UPDATE missions SET reward = 0.00 WHERE reward IS NULL"))
    op.execute(sa.text("UPDATE missions SET status = 'pending' WHERE status IS NULL"))

    op.execute(sa.text("UPDATE savings_goals SET current = 0.00 WHERE current IS NULL"))
    op.execute(sa.text("UPDATE savings_goals SET target = 1.00 WHERE target IS NULL OR target <= 0"))

    op.execute(sa.text("UPDATE card_purchases SET amount = 0.00 WHERE amount IS NULL"))
    op.execute(sa.text("UPDATE card_purchases SET status = 'pending' WHERE status IS NULL"))

    # 2. Add non-negative / positive check constraints safely and idempotently
    dialect_name = bind.dialect.name
    check_specs = [
        ("wallets", "chk_wallet_non_negative_balance", "ck_wallet_non_negative_balance", "balance >= 0"),
        ("wallets", "chk_wallet_non_negative_savings", "ck_wallet_non_negative_savings", "savings_balance >= 0"),
        ("missions", "chk_mission_non_negative_reward", "ck_mission_non_negative_reward", "reward >= 0"),
        ("card_purchases", "chk_purchase_non_negative_amount", "ck_purchase_non_negative_amount", "amount >= 0"),
        ("savings_goals", "chk_goal_non_negative_current", "ck_goal_non_negative_current", "current >= 0"),
        ("savings_goals", "chk_goal_positive_target", "ck_goal_positive_target", "target > 0"),
    ]

    if dialect_name == "postgresql":
        # Standardize on chk_* while remaining 100% idempotent if either ck_* or chk_* already exists
        for tbl, chk_name, legacy_ck_name, expr in check_specs:
            stmt = (
                f"DO $$ BEGIN "
                f"IF NOT EXISTS ("
                f"SELECT 1 FROM pg_constraint "
                f"WHERE conrelid = to_regclass('{tbl}') "
                f"AND conname IN ('{chk_name}', '{legacy_ck_name}')"
                f") THEN "
                f"ALTER TABLE {tbl} ADD CONSTRAINT {chk_name} CHECK ({expr}); "
                f"END IF; "
                f"EXCEPTION WHEN duplicate_object THEN NULL; "
                f"END $$;"
            )
            op.execute(sa.text(stmt))
    else:
        # SQLite / other dialect batch alter (skip constraints already present under chk_* or ck_*)
        by_table = {}
        for tbl, chk_name, legacy_ck_name, expr in check_specs:
            by_table.setdefault(tbl, []).append((chk_name, legacy_ck_name, expr))

        for tbl, specs in by_table.items():
            try:
                existing_checks = {c.get("name") for c in inspector.get_check_constraints(tbl)}
            except Exception:
                existing_checks = set()
            to_add = [
                (chk_name, expr)
                for chk_name, legacy_ck_name, expr in specs
                if chk_name not in existing_checks and legacy_ck_name not in existing_checks
            ]
            if not to_add:
                continue
            try:
                with op.batch_alter_table(tbl, schema=None) as batch_op:
                    for chk_name, expr in to_add:
                        batch_op.create_check_constraint(chk_name, expr)
            except Exception:
                pass

    # 3. Add missing performance & lockout lookup indexes idempotently
    if "audit_logs" in existing_tables:
        audit_cols = {c["name"] for c in inspector.get_columns("audit_logs")}
        if "created_date" in audit_cols:
            op.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_audit_logs_created_date ON audit_logs (created_date)"))

    if "game_completions" in existing_tables:
        game_cols = {c["name"] for c in inspector.get_columns("game_completions")}
        if "reward_date" in game_cols:
            op.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_game_completions_reward_date ON game_completions (reward_date)"))
        if "completion_date" in game_cols:
            op.execute(sa.text("CREATE INDEX IF NOT EXISTS ix_game_completions_completion_date ON game_completions (completion_date)"))


def downgrade() -> None:
    raise RuntimeError(
        "Schema downgrade is disabled to protect financial data integrity and ledger consistency."
    )
