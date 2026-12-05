from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class InsightOut(BaseModel):
    id: str
    icon: str      # مفاتيح متطابقة مع iconEmoji dict في ParentDashboard.jsx
    severity: str  # alert | warn | good | info
    text: str
    detail: str
    text_ar: Optional[str] = None
    detail_ar: Optional[str] = None


class ActivityOut(BaseModel):
    id: str
    title: str
    body: str
    title_ar: Optional[str] = None
    body_ar: Optional[str] = None
    color: str          # hex
    created_date: datetime
    child_name: Optional[str] = None