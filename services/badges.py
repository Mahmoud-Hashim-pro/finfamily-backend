from sqlalchemy.orm import Session

from db.models import User, UserBadge, Mission, MissionKind, MissionStatus, GameCompletion, Wallet
from services.games import GAME_CATALOG
from services.local_time import local_day_start_utc

BADGE_DEFS = [
    {
        "id": "first_chore",
        "name": "First Steps",
        "name_ar": "الخطوات الأولى",
        "icon": "🥇",
        "desc": "Completed your first approved chore",
        "desc_ar": "أتممت أول مهمة تمت الموافقة عليها",
    },
    {
        "id": "game_explorer",
        "name": "Game Explorer",
        "name_ar": "مستكشف الألعاب",
        "icon": "🎮",
        "desc": "Played every mini-game at least once",
        "desc_ar": "لعبت كل لعبة تعليمية مرة واحدة على الأقل",
    },
    {
        "id": "perfect_day",
        "name": "Perfect Day",
        "name_ar": "اليوم المثالي",
        "icon": "🌟",
        "desc": "Completed every mini-game in a single day",
        "desc_ar": "أتممت جميع الألعاب التعليمية في يوم واحد",
    },
    {
        "id": "week_streak",
        "name": "7-Day Streak",
        "name_ar": "سلسلة 7 أيام",
        "icon": "🔥",
        "desc": "7 days in a row of activity",
        "desc_ar": "7 أيام متتالية من النشاط والتعلم",
    },
    {
        "id": "super_saver",
        "name": "Super Saver",
        "name_ar": "المدّخر الخارق",
        "icon": "🐷",
        "desc": "Reached a savings goal",
        "desc_ar": "حققت هدف ادخار بالكامل",
    },
    {
        "id": "big_earner",
        "name": "Big Earner",
        "name_ar": "النجم المتميّز",
        "icon": "💰",
        "desc": "Earned 500 total XP",
        "desc_ar": "حصلت على 500 نقطة خبرة إجمالاً",
    },
]
BADGE_BY_ID = {b["id"]: b for b in BADGE_DEFS}


def _has_first_chore(db: Session, child: User) -> bool:
    return (
        db.query(Mission)
        .filter(Mission.assigned_to_id == child.id, Mission.kind == MissionKind.chore, Mission.status == MissionStatus.approved)
        .count()
        >= 1
    )


# "عدّى اللعبة" = حكم السيرفر نفسه (was_rewarded من compute_reward)، مش score/total اللي جايين من الكلاينت —
# عشان محاولة غلط بـ score=1,total=1 ماتفتحش شارات ولا بونص الـ Perfect Day.
# (was_rewarded=False يا إما إجابة غلط يا إما تكرار في نفس اليوم — ووقتها فيه صف rewarded أصلاً)

def _has_game_explorer(db: Session, child: User) -> bool:
    rows = (
        db.query(GameCompletion.game_id)
        .filter(GameCompletion.child_id == child.id, GameCompletion.was_rewarded == True)  # noqa: E712
        .distinct()
        .all()
    )
    return set(GAME_CATALOG.keys()).issubset({r[0] for r in rows})


def _has_perfect_day(db: Session, child: User) -> bool:
    today_start = local_day_start_utc()  # اليوم المحلي (بتوقيت مصر) مش يوم UTC
    rows = (
        db.query(GameCompletion.game_id)
        .filter(
            GameCompletion.child_id == child.id,
            GameCompletion.created_date >= today_start,
            GameCompletion.was_rewarded == True,  # noqa: E712
        )
        .distinct()
        .all()
    )
    return set(GAME_CATALOG.keys()).issubset({r[0] for r in rows})


def has_perfect_day(db: Session, child: User) -> bool:
    """الطفل عدّى كل الألعاب النهاردة؟ — بيتسأل كل يوم لبونص الـ Perfect Day (الشارة نفسها بتتفتح مرة واحدة بس)."""
    return _has_perfect_day(db, child)


def _has_week_streak(db: Session, child: User) -> bool:
    return (child.streak or 0) >= 7


def _has_super_saver(db: Session, child: User) -> bool:
    wallet = db.query(Wallet).filter(Wallet.owner_id == child.id).first()
    if not wallet:
        return False
    return any(
        (g.target is not None and g.target > 0) and ((g.current or 0) >= g.target)
        for g in wallet.savings_goals
    )


def _has_big_earner(db: Session, child: User) -> bool:
    return (child.xp or 0) >= 500


_CHECKS = {
    "first_chore": _has_first_chore,
    "game_explorer": _has_game_explorer,
    "perfect_day": _has_perfect_day,
    "week_streak": _has_week_streak,
    "super_saver": _has_super_saver,
    "big_earner": _has_big_earner,
}


def check_and_award_badges(db: Session, child: User) -> list[dict]:
    """
    بتفحص كل الشارات اللي الطفل لسه مافتحهاش، وتفتح أي واحدة استوفى شرطها فعلاً.
    بترجع ليستة الشارات اللي اتفتحت جديد بس (عشان الفرونت يحتفل بيها فورًا).
    آمنة تتنادى من أي مكان — الشارة المفتوحة مش بتتفتح مرتين.

    ملحوظة مهمة: الـ Session في المشروع ده معمول autoflush=False (db/database.py)،
    يعني أي تعديل عملته على object (زي mission.status = approved) قبل ما تنادي
    الدالة دي، لازم يتعمله db.flush() الأول — وإلا الاستعلامات هنا هتشوف الحالة
    القديمة قبل التعديل. عشان كده بنعمل flush هنا في أول الدالة نفسها كإجراء أمان،
    عشان محدش ينسى يعمله في الـ caller.
    """
    db.flush()

    already = {b.badge_id for b in db.query(UserBadge).filter(UserBadge.user_id == child.id).all()}
    newly_unlocked = []

    for bd in BADGE_DEFS:
        if bd["id"] in already:
            continue
        if _CHECKS[bd["id"]](db, child):
            db.add(UserBadge(user_id=child.id, badge_id=bd["id"]))
            already.add(bd["id"])
            newly_unlocked.append(bd)

    return newly_unlocked