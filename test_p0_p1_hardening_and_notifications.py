"""
Regression & Feature Test Suite for P0/P1 Hardening & API Enhancements:
- Migration 0004: preserves NULL monthly_limit (unlimited), enforces savings_goals CHECK constraints,
  adds missing indexes idempotently.
- main.py: 60s TTL readiness cache on GET /, /health/live, /health/ready, HTTP security headers.
- Notifications API: GET /api/notifications (parent & child role-specific items, Arabic fields,
  strict family/child isolation) and POST /api/notifications/device-token (validation, AuditLog,
  zero raw-token leakage).
- Arabic enrichment & response fields: insights/activity text_ar/detail_ar/title_ar/body_ar & None-safety,
  badges name_ar/desc_ar & None-safety, POST /api/lessons/complete returns current_streak.
- Security & Infra: /api/auth/logout & /auth/logout compat route (no duplicate /api/auth/api/auth/logout),
  limiter Redis URI credential redaction in logs, DB-backed admin_login brute-force lockout,
  requirements-lock.txt redis pin, and NullPool on Vercel + Neon -pooler.
"""

import logging
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta
from decimal import Decimal

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

import main
from core.limiter import init_limiter, _sanitize_storage_uri, limiter
from core.security import create_access_token, hash_password
from db.database import Base, SessionLocal, engine
from db.models import (
    AuditLog,
    CardPurchase,
    CardStatus,
    Family,
    Mission,
    MissionKind,
    MissionStatus,
    PurchaseStatus,
    SavingsGoal,
    Transaction,
    TransactionDirection,
    TransactionType,
    User,
    UserBadge,
    UserRole,
    Wallet,
)
from main import app
from services.badges import _has_super_saver

Base.metadata.create_all(bind=engine)
client = TestClient(app)

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))


def _uid() -> str:
    return uuid.uuid4().hex[:8]


def _make_family_bundle(prefix: str = "NF"):
    tag = _uid()
    db = SessionLocal()
    try:
        fam = Family(name=f"{prefix} Family {tag}", family_code=f"{prefix}{tag[:4].upper()}")
        db.add(fam)
        db.flush()

        parent = User(
            family_id=fam.id,
            role=UserRole.parent,
            full_name=f"{prefix} Parent",
            email=f"{prefix.lower()}.parent.{tag}@example.com",
            password_hash=hash_password("ParentPass123!"),
            is_active=True,
            token_version=1,
        )
        child = User(
            family_id=fam.id,
            role=UserRole.child,
            full_name=f"{prefix} Kid",
            is_active=True,
            token_version=1,
            xp=0,
            level=1,
            streak=0,
        )
        db.add_all([parent, child])
        db.flush()

        wallet = Wallet(
            owner_id=child.id,
            balance=Decimal("200.00"),
            savings_balance=Decimal("150.00"),
            card_status=CardStatus.active,
        )
        db.add(wallet)
        db.commit()

        p_tok = create_access_token(user_id=parent.id, family_id=fam.id, role="parent", email=parent.email, token_version=1)
        c_tok = create_access_token(user_id=child.id, family_id=fam.id, role="child", token_version=1)
        return {
            "family_id": fam.id,
            "parent_id": parent.id,
            "child_id": child.id,
            "wallet_id": wallet.id,
            "parent_headers": {"Authorization": f"Bearer {p_tok}"},
            "child_headers": {"Authorization": f"Bearer {c_tok}"},
        }
    finally:
        db.close()


# ===========================================================================
# 1. Migration 0004: NULL monthly_limit preserved, savings_goals checks, indexes
# ===========================================================================

def test_migration_0004_preserves_null_monthly_limit_adds_goal_checks_and_indexes(tmp_path):
    db_file = tmp_path / f"mig0004_{_uid()}.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))

    # Upgrade to 0003 first, insert a wallet with monthly_limit=NULL (unlimited)
    command.upgrade(cfg, "0003_mission_proof")
    eng = sa.create_engine(db_url)
    try:
        with eng.begin() as conn:
            conn.execute(sa.text("INSERT INTO families (id, name, family_code) VALUES ('f1', 'Fam', 'FAM004')"))
            conn.execute(sa.text("INSERT INTO users (id, family_id, role, full_name, is_active, token_version, mfa_enabled) VALUES ('c1', 'f1', 'child', 'Kid', 1, 1, 0)"))
            conn.execute(sa.text("INSERT INTO wallets (id, owner_id, balance, savings_balance, monthly_limit, is_simulated) VALUES ('w1', 'c1', NULL, NULL, NULL, 1)"))
    finally:
        eng.dispose()

    # Now upgrade to 0004
    command.upgrade(cfg, "head")

    eng = sa.create_engine(db_url)
    try:
        with eng.connect() as conn:
            row = conn.execute(sa.text("SELECT balance, savings_balance, monthly_limit FROM wallets WHERE id = 'w1'")).fetchone()
            assert float(row[0]) == 0.0
            assert float(row[1]) == 0.0
            assert row[2] is None, "monthly_limit=NULL (unlimited) must NOT be overwritten to 5000.00!"

        # Check constraints on savings_goals enforced
        with pytest.raises(sa.exc.IntegrityError):
            with eng.begin() as conn:
                conn.execute(sa.text("INSERT INTO savings_goals (id, wallet_id, name, target, current) VALUES ('g_neg', 'w1', 'Bad', 100, -5)"))
        with pytest.raises(sa.exc.IntegrityError):
            with eng.begin() as conn:
                conn.execute(sa.text("INSERT INTO savings_goals (id, wallet_id, name, target, current) VALUES ('g_zero', 'w1', 'BadTarget', 0, 0)"))

        # Verify missing indexes were added
        insp = sa.inspect(eng)
        audit_idx_names = {idx["name"] for idx in insp.get_indexes("audit_logs")}
        assert "ix_audit_logs_created_date" in audit_idx_names
        gc_idx_names = {idx["name"] for idx in insp.get_indexes("game_completions")}
        assert "ix_game_completions_reward_date" in gc_idx_names
        assert "ix_game_completions_completion_date" in gc_idx_names
    finally:
        eng.dispose()


# ===========================================================================
# 2. Health Probes, Readiness 60s TTL Cache & Security Headers
# ===========================================================================

def test_root_readiness_fallback_cached_for_60s(monkeypatch):
    calls = {"n": 0}

    def fake_verify(*args, **kwargs):
        calls["n"] += 1
        return False, "simulated schema lag"

    monkeypatch.setattr(main, "db_healthy", False)
    monkeypatch.setattr(main, "_readiness_last_checked", None)
    monkeypatch.setattr(main, "verify_database_readiness", fake_verify)

    for _ in range(4):
        res = client.get("/")
        assert res.status_code == 200
        assert res.json()["status"] == "degraded"

    assert calls["n"] == 1, f"Expected 1 readiness check within 60s TTL, got {calls['n']}"


def test_health_live_and_ready_endpoints(monkeypatch):
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "alive"

    monkeypatch.setattr(main, "db_healthy", True)
    ready_ok = client.get("/health/ready")
    assert ready_ok.status_code == 200
    assert ready_ok.json()["status"] == "ready"

    monkeypatch.setattr(main, "db_healthy", False)
    ready_fail = client.get("/health/ready")
    assert ready_fail.status_code == 503
    assert ready_fail.json()["status"] == "not_ready"


def test_http_security_headers_present():
    res = client.get("/health/live")
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert res.headers.get("permissions-policy") == "geolocation=(), microphone=(), camera=()"


# ===========================================================================
# 3. Notifications API (GET /api/notifications & POST /api/notifications/device-token)
# ===========================================================================

def test_notifications_role_specific_and_family_isolated():
    # Unauthenticated rejected
    assert client.get("/api/notifications").status_code == 401

    fam_a = _make_family_bundle("FamA")
    fam_b = _make_family_bundle("FamB")

    db = SessionLocal()
    try:
        # Family A data: frozen card, pending purchase, submitted chore, pending chore, allowance, goal, badge
        w_a = db.query(Wallet).filter(Wallet.id == fam_a["wallet_id"]).one()
        w_a.card_status = CardStatus.frozen
        w_a.daily_limit = Decimal("10.00")

        db.add(Transaction(
            wallet_id=w_a.id,
            family_id=fam_a["family_id"],
            type=TransactionType.card_purchase,
            direction=TransactionDirection.debit,
            amount=Decimal("25.00"),
            description="Snacks",
        ))
        db.add(Transaction(
            wallet_id=w_a.id,
            family_id=fam_a["family_id"],
            type=TransactionType.allowance,
            direction=TransactionDirection.credit,
            amount=Decimal("50.00"),
            description="Weekly pocket money",
        ))
        db.add(CardPurchase(
            family_id=fam_a["family_id"],
            child_id=fam_a["child_id"],
            wallet_id=w_a.id,
            merchant="FamA Toy Shop",
            category="Shopping",
            amount=Decimal("80.00"),
            status=PurchaseStatus.pending,
        ))
        db.add(Mission(
            family_id=fam_a["family_id"],
            assigned_to_id=fam_a["child_id"],
            created_by_id=fam_a["parent_id"],
            kind=MissionKind.chore,
            status=MissionStatus.submitted,
            title="FamA Clean Desk",
            reward=Decimal("20.00"),
        ))
        db.add(Mission(
            family_id=fam_a["family_id"],
            assigned_to_id=fam_a["child_id"],
            created_by_id=fam_a["parent_id"],
            kind=MissionKind.chore,
            status=MissionStatus.pending,
            title="FamA Read Book",
            reward=Decimal("15.00"),
        ))
        db.add(SavingsGoal(
            wallet_id=w_a.id,
            name="FamA Bike",
            target=Decimal("100.00"),
            current=Decimal("100.00"),
        ))
        db.add(UserBadge(user_id=fam_a["child_id"], badge_id="first_chore"))
        db.add(AuditLog(
            family_id=fam_a["family_id"],
            actor_id=fam_a["parent_id"],
            actor_role="parent",
            action="login_failed",
        ))
        db.commit()
    finally:
        db.close()

    # Parent A sees parent-specific notifications with all required fields
    res_p = client.get("/api/notifications", headers=fam_a["parent_headers"])
    assert res_p.status_code == 200, res_p.text
    p_data = res_p.json()
    assert isinstance(p_data["unread_count"], int)
    assert p_data["unread_count"] == len(p_data["items"])
    assert p_data["unread_count"] >= 6

    valid_types = {"approval", "alert", "chore", "allowance", "goal", "badge", "security"}
    valid_sev = {"alert", "warn", "info", "good"}
    valid_routes = {"approvals", "cards", "limits", "dashboard", "missions", "meeza", "wallet", "goals", "profile"}

    for item in p_data["items"]:
        for key in ("id", "type", "severity", "title", "title_ar", "body", "body_ar", "created_at", "route"):
            assert key in item and item[key], f"Missing/empty key {key} in {item}"
        assert item["type"] in valid_types
        assert item["severity"] in valid_sev
        assert item["route"] in valid_routes

    p_types = {it["type"] for it in p_data["items"]}
    assert {"alert", "approval", "chore", "goal", "badge", "security"} <= p_types

    # Child A sees child-specific notifications (allowance, pending chore, card alert, pending purchase, goal, badge)
    res_c = client.get("/api/notifications", headers=fam_a["child_headers"])
    assert res_c.status_code == 200, res_c.text
    c_data = res_c.json()
    c_types = {it["type"] for it in c_data["items"]}
    assert {"alert", "chore", "allowance", "approval", "goal", "badge"} <= c_types
    assert "security" not in c_types  # parent security logs not shown to child

    # Strict family isolation: Family B sees NONE of Family A's notifications
    res_b_parent = client.get("/api/notifications", headers=fam_b["parent_headers"])
    assert res_b_parent.status_code == 200
    assert res_b_parent.json()["items"] == []
    assert res_b_parent.json()["unread_count"] == 0

    res_b_child = client.get("/api/notifications", headers=fam_b["child_headers"])
    assert res_b_child.status_code == 200
    assert res_b_child.json()["items"] == []


def test_device_token_registration_validation_and_safe_audit():
    fam = _make_family_bundle("DT")
    raw_token = f"fcm_secret_device_token_{_uid()}_abcdef1234567890"

    # Unauthenticated -> 401
    assert client.post("/api/notifications/device-token", json={"token": raw_token, "platform": "android"}).status_code == 401

    # Too short token -> 422
    assert client.post(
        "/api/notifications/device-token",
        json={"token": "short", "platform": "android"},
        headers=fam["parent_headers"],
    ).status_code == 422

    # Too long token -> 422
    assert client.post(
        "/api/notifications/device-token",
        json={"token": "x" * 513, "platform": "ios"},
        headers=fam["parent_headers"],
    ).status_code == 422

    # Invalid platform -> 422
    assert client.post(
        "/api/notifications/device-token",
        json={"token": raw_token, "platform": "windows"},
        headers=fam["parent_headers"],
    ).status_code == 422

    # Valid registration for parent and child
    for headers, plat in ((fam["parent_headers"], "android"), (fam["child_headers"], "ios")):
        res = client.post(
            "/api/notifications/device-token",
            json={"token": raw_token, "platform": plat, "device_name": "Pixel 9"},
            headers=headers,
        )
        assert res.status_code == 200, res.text
        assert res.json() == {"status": "registered", "platform": plat}

    # Verify AuditLog recorded action WITHOUT logging raw token anywhere
    db = SessionLocal()
    try:
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.family_id == fam["family_id"], AuditLog.action == "device_token_registered")
            .all()
        )
        assert len(logs) == 2
        for log in logs:
            assert raw_token not in str(log.detail)
            assert raw_token != (log.target_id or "")
            assert log.detail["platform"] in ("android", "ios")
    finally:
        db.close()


# ===========================================================================
# 4. Arabic Enrichment, None Guards & Lesson current_streak
# ===========================================================================

def test_insights_activity_badges_arabic_enrichment_and_lesson_streak():
    fam = _make_family_bundle("AR")

    # Add a savings goal close to target and a submitted chore
    db = SessionLocal()
    try:
        w = db.query(Wallet).filter(Wallet.id == fam["wallet_id"]).one()
        db.add(SavingsGoal(wallet_id=w.id, name="Headphones", target=Decimal("100.00"), current=Decimal("95.00")))
        db.add(Mission(
            family_id=fam["family_id"],
            assigned_to_id=fam["child_id"],
            created_by_id=fam["parent_id"],
            kind=MissionKind.chore,
            status=MissionStatus.submitted,
            title="Wash Dishes",
            reward=Decimal("25.00"),
        ))
        db.commit()
    finally:
        db.close()

    # Insights have text_ar and detail_ar
    ins = client.get("/api/family/insights", headers=fam["parent_headers"])
    assert ins.status_code == 200
    ins_items = ins.json()
    assert len(ins_items) >= 1
    for item in ins_items:
        assert item["text"] and item["detail"]
        assert item["text_ar"] and item["detail_ar"]

    # Activity has title_ar and body_ar
    act = client.get("/api/family/activity", headers=fam["parent_headers"])
    assert act.status_code == 200
    act_items = act.json()
    assert len(act_items) >= 1
    for item in act_items:
        assert item["title"] and item["body"]
        assert item["title_ar"] and item["body_ar"]

    # Badges have name_ar and desc_ar for all 6 badges
    badges = client.get("/api/badges/mine", headers=fam["child_headers"])
    assert badges.status_code == 200
    b_items = badges.json()
    assert len(b_items) == 6
    for b in b_items:
        assert b["name"] and b["desc"]
        assert b["name_ar"] and b["desc_ar"]

    # POST /lessons/complete returns current_streak on first completion and replay
    les1 = client.post("/api/lessons/complete", json={"lesson_id": "les_1"}, headers=fam["child_headers"])
    assert les1.status_code == 200
    d1 = les1.json()
    assert "current_streak" in d1
    assert d1["current_streak"] >= 1

    les1_dup = client.post("/api/lessons/complete", json={"lesson_id": "les_1"}, headers=fam["child_headers"])
    assert les1_dup.status_code == 200
    d2 = les1_dup.json()
    assert d2["already_completed"] is True
    assert d2["current_streak"] == d1["current_streak"]


def test_badges_super_saver_handles_none_goal_values():
    fam = _make_family_bundle("NS")
    db = SessionLocal()
    try:
        child = db.query(User).filter(User.id == fam["child_id"]).one()
        w = db.query(Wallet).filter(Wallet.id == fam["wallet_id"]).one()
        w.savings_goals.append(SavingsGoal(wallet_id=w.id, name="ZeroCur", target=Decimal("50.00"), current=None))
        assert _has_super_saver(db, child) is False
        db.rollback()
    finally:
        db.close()


# ===========================================================================
# 5. Security, Route & Infra Fixes
# ===========================================================================

def test_logout_routes_clean_no_duplicate_prefix():
    fam = _make_family_bundle("LO")
    # /api/auth/logout works
    res1 = client.post("/api/auth/logout", headers=fam["parent_headers"])
    assert res1.status_code == 200

    # /auth/logout compat alias works (use child token since parent token was just revoked)
    res2 = client.post("/auth/logout", headers=fam["child_headers"])
    assert res2.status_code == 200

    # Duplicate buggy path /api/auth/api/auth/logout is gone (404)
    res_dup = client.post("/api/auth/api/auth/logout", headers=fam["child_headers"])
    assert res_dup.status_code == 404


def test_limiter_sanitizes_redis_password_in_logs(caplog):
    secret_pw = "SuperSecretRedisPass999"
    uri = f"redis://default:{secret_pw}@127.0.0.1:59998/0"
    sanitized = _sanitize_storage_uri(uri)
    assert secret_pw not in sanitized
    assert "127.0.0.1:59998" in sanitized

    with caplog.at_level(logging.INFO, logger="core.limiter"):
        init_limiter(uri)
        init_limiter(f"badscheme://user:{secret_pw}@badhost:9999")
    assert secret_pw not in caplog.text


def test_admin_login_db_backed_brute_force_lockout(monkeypatch):
    tag = _uid()
    email = f"lockout.admin.{tag}@finfamily.com"
    existing = [e for e in (os.environ.get("ADMIN_EMAILS") or "").split(",") if e.strip()]
    monkeypatch.setenv("ADMIN_EMAILS", ",".join(existing + [email]))
    monkeypatch.setattr(limiter, "enabled", False)

    db = SessionLocal()
    try:
        fam = Family(name=f"AdminLock {tag}", family_code=f"AL{tag[:4].upper()}")
        db.add(fam)
        db.flush()
        admin = User(
            family_id=fam.id,
            role=UserRole.admin,
            full_name="Lockout Admin",
            email=email,
            password_hash=hash_password("ValidAdminPass123!"),
            is_active=True,
            token_version=1,
        )
        db.add(admin)
        db.commit()
        admin_id = admin.id
    finally:
        db.close()

    # 5 failed attempts return 401
    for _ in range(5):
        r = client.post("/api/admin/auth/login", json={"email": email, "password": "WrongPassword!"})
        assert r.status_code == 401

    # 6th attempt is locked out with 429 even with the VALID password!
    locked = client.post("/api/admin/auth/login", json={"email": email, "password": "ValidAdminPass123!"})
    assert locked.status_code == 429
    assert "locked" in locked.json()["detail"].lower()

    # Age the audit rows past 15 minutes -> admin can log in again
    db = SessionLocal()
    try:
        old_time = datetime.utcnow() - timedelta(minutes=20)
        db.query(AuditLog).filter(
            AuditLog.actor_id == admin_id,
            AuditLog.action == "admin_login_failed",
        ).update({"created_date": old_time})
        db.commit()
    finally:
        db.close()

    unlocked = client.post("/api/admin/auth/login", json={"email": email, "password": "ValidAdminPass123!"})
    assert unlocked.status_code == 200


def test_requirements_lock_contains_redis():
    lock_path = os.path.join(BACKEND_DIR, "requirements-lock.txt")
    with open(lock_path, "r", encoding="utf-16") as f:
        lines = [line.strip() for line in f if line.strip()]
    assert "redis==5.2.1" in lines


def test_serverless_neon_pooler_uses_nullpool():
    script = (
        "import db.database as d; "
        "from sqlalchemy.pool import NullPool; "
        "assert isinstance(d.engine.pool, NullPool), type(d.engine.pool); "
        "print('NULLPOOL_OK')"
    )
    env = {
        **os.environ,
        "VERCEL": "1",
        "ENVIRONMENT": "development",
        "DATABASE_URL": "postgresql://user:pass@ep-test-pooler.us-east-2.aws.neon.tech/neondb",
    }
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "NULLPOOL_OK" in proc.stdout


def test_admin_login_direct_password_when_mfa_optional(monkeypatch):
    from core.config import is_admin_mfa_required

    monkeypatch.setenv("ADMIN_MFA_REQUIRED", "false")
    assert is_admin_mfa_required() is False

    suffix = uuid.uuid4().hex[:8]
    email = f"direct.admin.{suffix}@finfamily.com"
    monkeypatch.setenv("ADMIN_EMAILS", email)

    db = SessionLocal()
    try:
        fam = Family(name=f"Direct Admin Fam {suffix}", family_code=f"DA{suffix[:4].upper()}")
        db.add(fam)
        db.flush()
        admin_user = User(
            family_id=fam.id,
            role=UserRole.parent,
            full_name="Direct Admin",
            email=email,
            password_hash=hash_password("AdminDirect123!"),
            is_active=True,
            mfa_enabled=False,
            token_version=1,
        )
        db.add(admin_user)
        db.commit()
    finally:
        db.close()

    res = client.post("/api/admin/auth/login", json={"email": email, "password": "AdminDirect123!"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["mfa_required"] is False
    assert body["mfa_enrollment_required"] is False
    assert body["access_token"]
    assert body["admin"]["role"] == "admin"

    # Returned token grants admin portal access AND /auth/me succeeds
    ov = client.get("/api/admin/overview", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert ov.status_code == 200, ov.text
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200, me.text

