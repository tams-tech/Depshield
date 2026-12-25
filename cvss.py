"""CVSS v3.1 base score calculator from a vector string."""

from __future__ import annotations

import math
import re

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


def roundup_1dp(value: float) -> float:
    """CVSS 3.1 Roundup: always round up to one decimal place."""
    integer = round(value * 100_000)
    if integer % 10000 == 0:
        return integer / 100_000
    return (math.floor(integer / 10000) + 1) / 10


def cvss31_base_score(vector: str) -> float | None:
    """Compute the CVSS 3.1 base score for a vector such as
    ``CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H``.
    """
    if not vector or not vector.strip().upper().startswith(("CVSS:3.1/", "CVSS:3.0/")):
        return None
    metrics = dict(
        part.split(":", 1)
        for part in vector.strip().upper().split("/")[1:]
        if ":" in part
    )
    try:
        av, ac, pr, ui, scope = metrics["AV"], metrics["AC"], metrics["PR"], metrics["UI"], metrics["S"]
        c, i, a = metrics["C"], metrics["I"], metrics["A"]
        iss = 1 - (1 - CIA[c]) * (1 - CIA[i]) * (1 - CIA[a])
        if scope == "U":
            impact = 6.42 * iss
            pr_weight = PR_U[pr]
        elif scope == "C":
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
            pr_weight = PR_C[pr]
        else:
            return None
        exploitability = 8.22 * AV[av] * AC[ac] * pr_weight * UI[ui]
        if impact <= 0:
            return 0.0
        base = min(1.08 * (impact + exploitability), 10.0) if scope == "C" else min(impact + exploitability, 10.0)
        return roundup_1dp(base)
    except (KeyError, ValueError):
        return None


VECTOR_PATTERN = re.compile(r"CVSS:3\.[01]/[A-Za-z0-9:/.]+")
