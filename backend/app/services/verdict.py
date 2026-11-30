from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP

from app.core.config import Settings


@dataclass(frozen=True)
class VerdictOutput:
    ai_probability: Decimal
    ai_percentage: Decimal
    ai_percentage_str: str
    verdict_label: str
    thresholds: dict[str, float]
    advisory_notice: str


def compute_verdict(ai_probability: float, settings: Settings) -> VerdictOutput:
    clamped = max(0.0, min(1.0, float(ai_probability)))
    prob_dec = Decimal(str(clamped)).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    pct_dec = (prob_dec * Decimal("100")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    pct_float = float(pct_dec)

    t1 = float(settings.verdict_very_likely_authentic_max)
    t2 = float(settings.verdict_likely_authentic_max)
    t3 = float(settings.verdict_inconclusive_max)
    t4 = float(settings.verdict_likely_ai_max)

    if pct_float < t1:
        label = "Very Likely Authentic"
    elif pct_float < t2:
        label = "Likely Authentic"
    elif pct_float <= t3:
        label = "Inconclusive"
    elif pct_float <= t4:
        label = "Likely AI-Generated"
    else:
        label = "Very Likely AI-Generated"

    return VerdictOutput(
        ai_probability=prob_dec,
        ai_percentage=pct_dec,
        ai_percentage_str=f"{pct_dec:.2f}",
        verdict_label=label,
        thresholds={
            "very_likely_authentic_max": t1,
            "likely_authentic_max": t2,
            "inconclusive_max": t3,
            "likely_ai_max": t4,
        },
        advisory_notice=settings.verdict_advisory_notice,
    )
