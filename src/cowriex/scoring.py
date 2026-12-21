"""Evidence-based session risk scoring (0-100) for Cowrie-X."""

from __future__ import annotations

from dataclasses import dataclass, field

from .mitre import score_command

TECHNIQUE_WEIGHTS: dict[str, int] = {
    "T1082": 5,
    "T1083": 5,
    "T1033": 5,
    "T1057": 5,
    "T1016": 5,
    "T1021.004": 5,
    "T1078": 10,
    "T1110": 10,
    "T1087": 10,
    "T1059.004": 15,
    "T1105": 20,
    "T1222": 15,
    "T1053.003": 20,
    "T1543.002": 20,
    "T1070.004": 20,
    "T1555": 25,
    "T1003": 30,
    "T1098": 30,
    "T1486": 30,
    "T1496": 30,
    "T1505.003": 30,
}

CRITICAL_TECHNIQUES: frozenset[str] = frozenset(
    {"T1098", "T1486", "T1003", "T1496", "T1505.003"}
)


@dataclass
class SessionRiskState:
    seen_techniques: set[str] = field(default_factory=set)
    failed_logins: int = 0
    honeytoken_hits: int = 0
    hassh_bonus_applied: bool = False
    score: int = 0


class RiskScorer:
    """Computes bounded 0-100 behavioral risk per session without noise inflation."""

    def __init__(self, alert_threshold: int = 70) -> None:
        self.alert_threshold = alert_threshold
        self._sessions: dict[str, SessionRiskState] = {}

    def _state(self, session_id: str) -> SessionRiskState:
        st = self._sessions.get(session_id)
        if st is None:
            st = SessionRiskState()
            self._sessions[session_id] = st
        return st

    def score_event(
        self,
        session_id: str,
        eventid: str,
        *,
        command: str = "",
        hassh_threat_level: str = "",
    ) -> dict[str, object]:
        st = self._state(session_id)
        new_techniques: list[str] = []

        if eventid == "cowriex.login.failed":
            st.failed_logins += 1
            if "T1110" not in st.seen_techniques:
                st.seen_techniques.add("T1110")
                new_techniques.append("T1110")
        elif eventid == "cowriex.login.success":
            for tid in ("T1021.004", "T1078"):
                if tid not in st.seen_techniques:
                    st.seen_techniques.add(tid)
                    new_techniques.append(tid)
        elif eventid == "cowriex.honeytoken.access":
            st.honeytoken_hits += 1
            if "T1555" not in st.seen_techniques:
                st.seen_techniques.add("T1555")
                new_techniques.append("T1555")
        elif eventid == "cowriex.command.input" and command:
            scored = score_command(command)
            for tid in scored.get("mitre_techniques", []):
                if tid not in st.seen_techniques:
                    st.seen_techniques.add(tid)
                    new_techniques.append(tid)

        base = sum(TECHNIQUE_WEIGHTS.get(t, 10) for t in st.seen_techniques)

        # Failed login floor up to 60 for sustained brute-force bursts
        if st.failed_logins >= 5:
            base = max(base, min(60, 20 + st.failed_logins * 4))

        # Honeytoken floor (high-confidence deception tripwire)
        if st.honeytoken_hits > 0:
            base = max(base, 75)

        # Known malicious HASSH bonus applied once per session
        if hassh_threat_level in {"high", "critical"} and not st.hassh_bonus_applied:
            st.hassh_bonus_applied = True
        if st.hassh_bonus_applied:
            base += 20

        # Single low-stage event cap at 40 unless critical technique or honeytoken
        has_critical = bool(st.seen_techniques & CRITICAL_TECHNIQUES)
        if len(st.seen_techniques) <= 1 and st.honeytoken_hits == 0 and not has_critical and st.failed_logins < 5:
            base = min(base, 40)

        st.score = min(100, base)
        high_risk = st.score >= self.alert_threshold or has_critical
        return {
            "risk_score": st.score,
            "mitre_techniques": sorted(st.seen_techniques),
            "new_techniques": new_techniques,
            "high_risk": high_risk,
        }

    def close_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)
