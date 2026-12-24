"""Final report: the overall risk is calculated, never asked of the LLM.

The LLM only drafts the executive summary, the "key risks" and the
"immediate actions" (three free-text fields); the risk badge, the grouping
of findings by severity, and the list of per-finding recommendations
(state.remediation) come exclusively from the deterministic core, with a
deterministic fallback if the LLM replies with nothing usable.
"""
from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.config import get_settings
from core.state import Finding, MissionState, Severity, compute_overall_risk

from .base_agent import BaseAgent

TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")


class ReportAgent(BaseAgent):
    name = "report"

    def __init__(self) -> None:
        super().__init__()
        self._env = Environment(
            loader=FileSystemLoader(TEMPLATES_DIR),
            autoescape=select_autoescape(["html"]),
        )

    async def run(self, state: MissionState) -> MissionState:
        state.current_agent = self.name
        settings = get_settings()

        overall_risk = compute_overall_risk(state.findings)  # never asked of the LLM
        findings_by_severity = self._group_by_severity(state.findings)

        llm_summary = await self.ask_llm(
            system_prompt=(
                "Tu es un assistant de redaction de rapport de test d'intrusion autorise, "
                "pour un public RSSI/direction technique. Tu rediges en francais un resume "
                "executif (3 a 5 phrases), une liste courte de risques principaux (titres), "
                "et une liste d'actions immediates prioritaires. Tu ne mentionnes jamais une "
                "severite differente de celle fournie : ce sont des faits deja etablis, pas "
                "des hypotheses a reformuler. "
                'Reponds uniquement en JSON: {"executive_summary": str, "key_risks": '
                '[str, ...], "immediate_actions": [str, ...]}.'
            ),
            user_prompt=(
                f"Risque global (calcule, non modifiable): {overall_risk.name}. "
                f"Findings: {[(f.title, f.severity.name, f.remediation) for f in state.findings]}. "
                f"Pistes non confirmees: {[l.title for l in state.leads]}."
            ),
        )
        executive_summary = llm_summary.get("executive_summary") or self._fallback_executive_summary(
            state, overall_risk
        )
        key_risks = [str(r) for r in self._as_list(llm_summary.get("key_risks"))] or [
            f.title for f in state.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
        ][:5]
        immediate_actions = [
            str(a) for a in self._as_list(llm_summary.get("immediate_actions"))
        ] or self._fallback_immediate_actions(state.findings)

        created_at = datetime.fromisoformat(state.created_at)
        updated_at = datetime.fromisoformat(state.updated_at)
        duration_seconds = max(0.0, (updated_at - created_at).total_seconds())
        duration = f"{int(duration_seconds // 60)}m {int(duration_seconds % 60)}s"

        context = {
            "mission": state,
            "overall_risk": overall_risk.name,
            "findings_by_severity": findings_by_severity,
            "executive_summary": executive_summary,
            "key_risks": key_risks,
            "immediate_actions": immediate_actions,
            "created_at_display": created_at.strftime("%d/%m/%Y %H:%M UTC"),
            "duration": duration,
            "generated_at": datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC"),
        }
        # Template rendering, the HTML write and (above all) WeasyPrint's
        # PDF layout are synchronous and can take noticeable time on a large
        # report. Run them in a worker thread so the event loop keeps
        # serving the dashboard, other requests and an abort during
        # generation (audit perf 3).
        report_path, pdf_error = await asyncio.to_thread(
            self._render_report, context, settings.reports_dir, state.mission_id
        )
        if pdf_error:
            self.log_error(state, f"Echec generation PDF: {pdf_error}")
        state.report_path = report_path

        state.completed_phases.append(self.name)
        state.attack_chain.append({"phase": self.name, "summary": "Rapport genere."})
        state.status = "completed"
        return state

    def _render_report(self, context: dict, reports_dir: str, mission_id: str) -> tuple[str, Optional[str]]:
        """Synchronous render + write + PDF, run in a worker thread.

        Returns (report_path, pdf_error_or_None). Mutating state and
        logging the error stay on the caller's side (the event loop).
        """
        os.makedirs(reports_dir, exist_ok=True)
        html_content = self._env.get_template("report.html").render(**context)
        html_path = os.path.join(reports_dir, f"{mission_id}.html")
        pdf_path = os.path.join(reports_dir, f"{mission_id}.pdf")
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(html_content)
        try:
            # Deferred import: WeasyPrint requires native libraries
            # (Pango/Cairo/GObject) present in the Docker image but not
            # necessarily on every development machine. A failure here
            # must never block the mission: the HTML report is enough.
            from weasyprint import HTML

            HTML(string=html_content, base_url=reports_dir).write_pdf(pdf_path)
            return pdf_path, None
        except Exception as exc:  # noqa: BLE001 - the HTML report stays available even if the PDF fails
            return html_path, str(exc)

    @staticmethod
    def _group_by_severity(findings: list[Finding]) -> dict[str, list[Finding]]:
        groups: dict[str, list[Finding]] = {s.name.lower(): [] for s in Severity}
        for finding in findings:
            groups[finding.severity.name.lower()].append(finding)
        return groups

    @staticmethod
    def _fallback_immediate_actions(findings: list[Finding]) -> list[str]:
        # Deterministic fallback: the recommendations for the highest
        # confirmed severity present, never an LLM opinion. Several
        # findings commonly share identical remediation text (e.g. every
        # Nikto finding on a different port) - deduplicated here (order
        # preserved) rather than padding "actions immediates" with
        # repeats of the same sentence (docs/HISTORY.md, section 23).
        for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            texts = [f.remediation for f in findings if f.severity == severity and f.remediation]
            if texts:
                return list(dict.fromkeys(texts))[:5]
        return []

    @staticmethod
    def _fallback_executive_summary(state: MissionState, overall_risk: Severity) -> str:
        counts = {s.name: 0 for s in Severity}
        for finding in state.findings:
            counts[finding.severity.name] += 1
        return (
            f"Le test d'intrusion mene sur {state.target.host} a identifie {len(state.findings)} "
            f"constatation(s) confirmee(s), pour un risque global {overall_risk.name}. "
            f"Repartition : {counts['CRITICAL']} CRITICAL, {counts['HIGH']} HIGH, "
            f"{counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW, {counts['INFO']} INFO. "
            "(Resume genere automatiquement : le modele local n'a pas produit de texte exploitable.)"
        )
