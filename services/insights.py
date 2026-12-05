import uuid
from datetime import datetime, timedelta
from typing import Dict, List

from sqlalchemy import func
from sqlalchemy.orm import Session

from db.models import (
    User, UserRole, Wallet, SavingsGoal, Mission, MissionKind, MissionStatus,
    Transaction, TransactionType, CardPurchase, PurchaseStatus,
)
from services.scoring import _debit_spend_since
from services.local_time import local_day_start_utc

SEVERITY_ORDER = {"alert": 0, "warn": 1, "info": 2, "good": 3}

_LIMIT_PERIOD_AR = {
    "daily": "اليومي",
    "weekly": "الأسبوعي",
    "monthly": "الشهري",
}


def _insight(
    icon: str,
    severity: str,
    text: str,
    detail: str,
    text_ar: str,
    detail_ar: str,
) -> dict:
    return {
        "id": str(uuid.uuid4()),
        "icon": icon,
        "severity": severity,
        "text": text,
        "detail": detail,
        "text_ar": text_ar,
        "detail_ar": detail_ar,
    }


def build_family_insights(db: Session, parent: User) -> List[dict]:
    """
    تنبيهات حقيقية 100% مبنية على قواعد واضحة (rule-based) من بيانات الـ DB الفعلية —
    مش نداء لموديل AI؛ ده تحليل مباشر للأنماط زي أي نظام تنبيهات عادي.
    """
    children = db.query(User).filter(User.family_id == parent.family_id, User.role == UserRole.child).all()
    insights: List[dict] = []
    now = datetime.utcnow()
    today_start = local_day_start_utc()

    child_ids = [c.id for c in children]
    wallets_by_owner: Dict[str, Wallet] = {}
    goals_by_wallet: Dict[str, List[SavingsGoal]] = {}

    if child_ids:
        wallets = db.query(Wallet).filter(Wallet.owner_id.in_(child_ids)).all()
        wallets_by_owner = {w.owner_id: w for w in wallets}
        wallet_ids = [w.id for w in wallets]
        if wallet_ids:
            for g in db.query(SavingsGoal).filter(SavingsGoal.wallet_id.in_(wallet_ids)).all():
                goals_by_wallet.setdefault(g.wallet_id, []).append(g)

    for c in children:
        wallet = wallets_by_owner.get(c.id)
        if not wallet:
            continue

        card_status_val = wallet.card_status.value if hasattr(wallet.card_status, "value") else str(wallet.card_status or "active")
        if card_status_val == "frozen":
            insights.append(_insight(
                "shield-alert",
                "alert",
                f"{c.full_name}'s card is frozen",
                "Unfreeze it from Family Cards if this was resolved.",
                f"بطاقة {c.full_name} مجمّدة",
                "يمكنك إلغاء تجميد البطاقة من إدارة بطاقات العائلة إذا تم حل الأمر.",
            ))
        elif card_status_val == "deactivated":
            insights.append(_insight(
                "shield-alert",
                "alert",
                f"{c.full_name}'s card is deactivated",
                "Claim a new card from Family Cards to reactivate.",
                f"تم إيقاف بطاقة {c.full_name}",
                "اطلب بطاقة جديدة من إدارة بطاقات العائلة لإعادة التفعيل.",
            ))

        # `is not None` (مش truthiness): حد = 0 معناه "الصرف متوقف" وأي صرف فوقه تخطي — نفس _over_any_limit والـ scoring
        # ونافذة اليوم = اليوم المحلي (بتوقيت مصر) نفس نافذة الإنفاذ
        exceeded = []
        if wallet.daily_limit is not None and _debit_spend_since(db, wallet.id, today_start) > float(wallet.daily_limit):
            exceeded.append("daily")
        if wallet.weekly_limit is not None and _debit_spend_since(db, wallet.id, now - timedelta(days=7)) > float(wallet.weekly_limit):
            exceeded.append("weekly")
        if wallet.monthly_limit is not None and _debit_spend_since(db, wallet.id, now - timedelta(days=30)) > float(wallet.monthly_limit):
            exceeded.append("monthly")
        if exceeded:
            exceeded_ar = " و".join(_LIMIT_PERIOD_AR[p] for p in exceeded)
            insights.append(_insight(
                "trending-down",
                "warn",
                f"{c.full_name} exceeded a spending limit",
                f"Over the {', '.join(exceeded)} limit — consider reviewing it.",
                f"تجاوز {c.full_name} حد الصرف",
                f"تم تجاوز الحد {exceeded_ar} — يُنصح بمراجعة حدود الصرف.",
            ))

        bal = float(wallet.balance or 0)
        sav = float(wallet.savings_balance or 0)
        total_funds = bal + sav
        if total_funds > 0 and (sav / total_funds) >= 0.5:
            pct = round((sav / total_funds) * 100)
            insights.append(_insight(
                "piggy-bank",
                "good",
                f"{c.full_name} is a great saver",
                f"{pct}% of their funds are in savings right now.",
                f"{c.full_name} مدّخر ممتاز",
                f"{pct}% من أمواله في الادخار حالياً.",
            ))

        for goal in goals_by_wallet.get(wallet.id, []):
            goal_current = float(goal.current or 0)
            goal_target = float(goal.target or 0)
            if goal_target > 0 and 0.9 <= (goal_current / goal_target) < 1:
                insights.append(_insight(
                    "sparkles",
                    "info",
                    f"{c.full_name} is close to a savings goal!",
                    f"{goal.name}: {goal_current:.0f}/{goal_target:.0f} EGP",
                    f"{c.full_name} قريب من تحقيق هدف ادخار!",
                    f"{goal.name}: {goal_current:.0f}/{goal_target:.0f} ج.م",
                ))

    pending_chores = (
        db.query(Mission)
        .filter(Mission.family_id == parent.family_id, Mission.kind == MissionKind.chore, Mission.status == MissionStatus.submitted)
        .count()
    )
    if pending_chores:
        insights.append(_insight(
            "wallet",
            "info",
            f"{pending_chores} chore(s) waiting for your review",
            "Head to Chores to approve or reject them.",
            f"لديك {pending_chores} مهمة بانتظار المراجعة",
            "انتقل إلى المهام للموافقة عليها أو رفضها.",
        ))

    pending_redemptions = (
        db.query(Mission)
        .filter(Mission.family_id == parent.family_id, Mission.kind == MissionKind.redemption, Mission.status == MissionStatus.submitted)
        .count()
    )
    if pending_redemptions:
        insights.append(_insight(
            "wallet",
            "info",
            f"{pending_redemptions} reward request(s) waiting",
            "Head to Reward Requests to approve or reject them.",
            f"لديك {pending_redemptions} طلب مكافأة بانتظار المراجعة",
            "انتقل إلى طلبات المكافآت للموافقة عليها أو رفضها.",
        ))

    pending_purchases = (
        db.query(CardPurchase)
        .filter(CardPurchase.family_id == parent.family_id, CardPurchase.status == PurchaseStatus.pending)
        .count()
    )
    if pending_purchases:
        insights.append(_insight(
            "wallet",
            "warn",
            f"{pending_purchases} card purchase(s) need your approval",
            "They went over a spending limit — head to Purchase Approvals.",
            f"لديك {pending_purchases} عملية شراء بالبطاقة تحتاج موافقتك",
            "تجاوزت حد الصرف — انتقل إلى موافقات المشتريات.",
        ))

    if not insights:
        insights.append(_insight(
            "trending-up",
            "good",
            "Everything looks healthy this week 🎉",
            "No alerts right now — the family's finances look on track.",
            "كل شيء يسير بشكل ممتاز هذا الأسبوع 🎉",
            "لا توجد تنبيهات حالياً — الوضع المالي للعائلة في المسار الصحيح.",
        ))

    insights.sort(key=lambda i: SEVERITY_ORDER.get(i["severity"], 9))
    return insights


def build_family_activity(db: Session, parent: User, limit: int = 10) -> List[dict]:
    """آخر الأحداث الحقيقية في العيلة (مهام اتوافق عليها/اترفضت/اتبعتت، مصروف اتبعت، مشتريات كارت) — مبنية من Mission/Transaction/CardPurchase الفعليين."""
    safe_limit = max(1, min(int(limit or 10), 100))
    children = {
        c.id: c.full_name
        for c in db.query(User).filter(User.family_id == parent.family_id, User.role == UserRole.child).all()
    }
    events = []

    mission_ts = func.coalesce(Mission.reviewed_date, Mission.updated_date, Mission.created_date)
    missions = (
        db.query(Mission)
        .filter(Mission.family_id == parent.family_id, Mission.status != MissionStatus.pending)
        .order_by(mission_ts.desc())
        .limit(safe_limit)
        .all()
    )
    for m in missions:
        name = children.get(m.assigned_to_id, "Someone")
        reward_val = float(m.reward or 0)
        if m.status == MissionStatus.submitted:
            # طلب الصرف (redemption) بيتعمل submitted على طول — ده طلب مكافأة مستني موافقة، مش مهمة خلصت
            if m.kind == MissionKind.redemption:
                title, body = f"{name} requested a reward", f"{m.title} · {reward_val:.0f} EGP"
                title_ar, body_ar = f"طلب {name} مكافأة", f"{m.title} · {reward_val:.0f} ج.م"
            else:
                title, body = f"{name} completed a task", m.title
                title_ar, body_ar = f"أنهى {name} مهمة", m.title
            events.append({
                "id": f"m-{m.id}-submitted",
                "title": title,
                "body": body,
                "title_ar": title_ar,
                "body_ar": body_ar,
                "color": "#f97316",
                "created_date": m.updated_date or m.created_date,
                "child_name": name,
            })
        elif m.status == MissionStatus.approved:
            if m.kind == MissionKind.redemption:
                verb = "reward was approved"
                title_ar = f"تمت الموافقة على مكافأة {name}"
            else:
                verb = "chore was approved & paid"
                title_ar = f"تمت الموافقة وصرف مكافأة مهمة {name}"
            events.append({
                "id": f"m-{m.id}-approved",
                "title": f"{name}'s {verb}",
                "body": f"{m.title} · {reward_val:.0f} EGP",
                "title_ar": title_ar,
                "body_ar": f"{m.title} · {reward_val:.0f} ج.م",
                "color": "#00B894",
                "created_date": m.reviewed_date or m.updated_date or m.created_date,
                "child_name": name,
            })
        elif m.status == MissionStatus.rejected:
            events.append({
                "id": f"m-{m.id}-rejected",
                "title": f"{name}'s request was rejected",
                "body": m.title,
                "title_ar": f"تم رفض طلب {name}",
                "body_ar": m.title,
                "color": "#ef4444",
                "created_date": m.reviewed_date or m.updated_date or m.created_date,
                "child_name": name,
            })

    if children:
        wallets = db.query(Wallet).filter(Wallet.owner_id.in_(list(children.keys()))).all()
        wallet_to_child = {w.id: children.get(w.owner_id, "Someone") for w in wallets}
        if wallet_to_child:
            allowances = (
                db.query(Transaction)
                .filter(
                    Transaction.wallet_id.in_(list(wallet_to_child.keys())),
                    Transaction.type == TransactionType.allowance,
                )
                .order_by(Transaction.created_date.desc())
                .limit(safe_limit)
                .all()
            )
            for t in allowances:
                name = wallet_to_child.get(t.wallet_id, "Someone")
                amt_val = float(t.amount or 0)
                events.append({
                    "id": f"t-{t.id}",
                    "title": f"Sent allowance to {name}",
                    "body": f"{amt_val:.0f} EGP · {t.description}",
                    "title_ar": f"تم إرسال مصروف إلى {name}",
                    "body_ar": f"{amt_val:.0f} ج.م · {t.description}",
                    "color": "#3b82f6",
                    "created_date": t.created_date,
                    "child_name": name,
                })

    purchase_ts = func.coalesce(CardPurchase.reviewed_date, CardPurchase.created_date)
    purchases = (
        db.query(CardPurchase)
        .filter(CardPurchase.family_id == parent.family_id, CardPurchase.status != PurchaseStatus.pending)
        .order_by(purchase_ts.desc())
        .limit(safe_limit)
        .all()
    )
    for p in purchases:
        name = children.get(p.child_id, "Someone")
        amt_val = float(p.amount or 0)
        if p.status == PurchaseStatus.completed:
            events.append({
                "id": f"p-{p.id}",
                "title": f"{name} paid with their card",
                "body": f"{p.merchant} · {amt_val:.0f} EGP",
                "title_ar": f"دفع {name} باستخدام البطاقة",
                "body_ar": f"{p.merchant} · {amt_val:.0f} ج.م",
                "color": "#0F2D52",
                "created_date": p.created_date,
                "child_name": name,
            })
        elif p.status == PurchaseStatus.rejected:
            events.append({
                "id": f"p-{p.id}",
                "title": f"{name}'s card purchase was declined",
                "body": f"{p.merchant} · {amt_val:.0f} EGP",
                "title_ar": f"تم رفض عملية شراء ببطاقة {name}",
                "body_ar": f"{p.merchant} · {amt_val:.0f} ج.م",
                "color": "#ef4444",
                "created_date": p.reviewed_date or p.created_date,
                "child_name": name,
            })

    events.sort(key=lambda e: e["created_date"] or datetime.min, reverse=True)
    return events[:safe_limit]