from __future__ import annotations

import logging

from .models import Finding

logger = logging.getLogger(__name__)


class Responder:
    def __init__(self, threshold: float = 70.0):
        self.threshold = threshold

    def evaluate(self, finding: Finding) -> str:
        if finding.risk_score is None:
            action = "manual_review"
        elif finding.risk_score >= self.threshold:
            action = "would_block"
        elif finding.risk_score >= self.threshold * 0.5:
            action = "alert"
        else:
            action = "monitor"
        finding.recommended_action = action
        logger.info("Response plan for %s (%s): %s", finding.indicator.value, finding.verdict, action)
        return action
