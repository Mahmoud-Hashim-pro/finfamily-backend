from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class BadgeOut(BaseModel):
    id: str
    name: str
    name_ar: Optional[str] = None
    icon: str
    desc: str
    desc_ar: Optional[str] = None
    unlocked: bool
    unlocked_date: Optional[datetime] = None