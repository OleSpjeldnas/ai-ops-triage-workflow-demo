"""
Controlled-Environment Demonstration
Automated Upwork ToS Hygiene & Sanitization Guard Test.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent

FORBIDDEN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.ASCII)),
    ("mail_link", re.compile("mail" + "to:", re.IGNORECASE | re.ASCII)),
    ("tel_link", re.compile(r"\btel" + ":", re.IGNORECASE | re.ASCII)),
    (
        "phone_number",
        re.compile(
            r"(?:(?<![A-Za-z0-9])(?:\+|00)[1-9](?:[\s().-]*\d){6,14}(?![A-Za-z0-9])"
            r"|(?<![A-Za-z0-9])(?:1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}(?![A-Za-z0-9])"
            r"|(?<![A-Za-z0-9])(?:1[\s.-])?\d{3}[\s.-]\d{3}[\s.-]\d{4}(?![A-Za-z0-9])"
            r"|(?<![A-Za-z0-9])1?[2-9]\d{2}[2-9]\d{6}(?![A-Za-z0-9]))",
            re.ASCII,
        ),
    ),
    (
        "booking_or_social_contact",
        re.compile(
            "|".join(
                [
                    "cal" + "endly",
                    "cal" + r"\.com/",
                    "linked" + r"in\.com",
                    "twit" + r"ter\.com",
                    r"https?://x" + r"\.com/",
                    "whats" + "app",
                    "wa" + r"\.me/",
                    "t" + r"\.me/",
                    "tele" + "gram",
                    "dis" + r"cord\.gg",
                    "dis" + r"cord\.com/invite",
                    "slack" + r"\.com/invite",
                ]
            ),
            re.IGNORECASE,
        ),
    ),
]


class TestSanitizationHygiene(unittest.TestCase):
    def test_zero_off_platform_contact_leaks(self) -> None:
        violations: list[str] = []
        for path in ROOT_DIR.rglob("*"):
            if path.is_dir() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            rel = path.relative_to(ROOT_DIR)
            content = path.read_text(encoding="utf-8", errors="ignore")
            for name, pattern in FORBIDDEN_RULES:
                matches = pattern.findall(content)
                if matches:
                    violations.append(f"{rel}: matched {name} ({matches[:3]})")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_controlled_environment_label_present(self) -> None:
        for rel in ("README.md", "index.html", "ARCHITECTURE.md", "WALKTHROUGH_90S.md"):
            text = (ROOT_DIR / rel).read_text(encoding="utf-8")
            self.assertIn(
                "Controlled-Environment Demonstration",
                text,
                f"Missing Controlled-Environment Demonstration label in {rel}",
            )


if __name__ == "__main__":
    unittest.main()
