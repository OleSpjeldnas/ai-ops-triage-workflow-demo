"""
Controlled-Environment Demonstration
Automated Upwork ToS Hygiene & Sanitization Guard Test.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent

_JS_WS = r" \t\n\r\f\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_JS_HWS = r" \t\f\v\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\ufeff"
_BARE_LABEL_PREFIX = r"(?:(?<=<!--)|(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)(?<!--))"

FORBIDDEN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.ASCII)),
    ("mail_link", re.compile("mail" + "to:", re.IGNORECASE | re.ASCII)),
    ("tel_link", re.compile(r"\btel" + ":", re.IGNORECASE | re.ASCII)),
    (
        "phone_number",
        re.compile(
            rf"(?:(?<![A-Za-z0-9])(?:\+|00)[1-9](?:[{_JS_WS}().-]*[0-9]){{6,14}}(?![A-Za-z0-9])"
            rf"|(?<![A-Za-z0-9])(?:1[{_JS_WS}.-]?)?\([0-9]{{3}}\)[{_JS_WS}.-]?[0-9]{{3}}[{_JS_WS}.-]?[0-9]{{4}}(?![A-Za-z0-9])"
            rf"|(?<![A-Za-z0-9])(?:1[{_JS_WS}.-])?[0-9]{{3}}[{_JS_WS}.-][0-9]{{3}}[{_JS_WS}.-][0-9]{{4}}(?![A-Za-z0-9])"
            r"|(?<![A-Za-z0-9])1?[2-9][0-9]{2}[2-9][0-9]{6}(?![A-Za-z0-9]))"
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
                    "insta" + r"gram\.com",
                    "tik" + r"tok\.com",
                    "threads" + r"\.net",
                    "bsky" + r"\.app",
                    "whats" + "app",
                    "wa" + r"\.me/",
                    "t" + r"\.me/",
                    "signal" + r"\.me/",
                    "sk" + "ype:",
                    "tele" + "gram",
                    "dis" + r"cord\.gg",
                    "dis" + r"cord\.com/invite",
                    "slack" + r"\.com/invite",
                    rf"(?<![A-Za-z0-9_])(?:dis{'cord'}|tele{'gram'}|twit{'ter'}|insta{'gram'}|tik{'tok'}|linked{'in'}|sk{'ype'}|th{'reads'}|blue{'sky'}|bs{'ky'}|sig{'nal'}|whats{'app'}|we{'chat'}|snap{'chat'}|sl{'ack'}|x|tg|ig|wa)[{_JS_WS}]+(?:handle|username|user|id)[{_JS_WS}]*:[{_JS_WS}]*\x40?[A-Za-z0-9_.-]{{2,32}}",
                    rf"{_BARE_LABEL_PREFIX}(?:dis{'cord'}|tele{'gram'}|twit{'ter'}|insta{'gram'}|tik{'tok'}|linked{'in'}|sk{'ype'}|blue{'sky'}|bs{'ky'}|whats{'app'}|we{'chat'}|snap{'chat'}|tg|ig|wa)[{_JS_HWS}]*:[{_JS_HWS}]*\x40?[A-Za-z0-9_.-]{{2,32}}",
                    rf"(?<![A-Za-z0-9_])(?:(?:chat|connect)[{_JS_WS}]+with[{_JS_WS}]+(?:me|us)|get[{_JS_WS}]+in[{_JS_WS}]+touch(?:[{_JS_WS}]+with[{_JS_WS}]+(?:me|us))?|send[{_JS_WS}]+(?:me|us)[{_JS_WS}]+a[{_JS_WS}]+(?:message|dm|note)|(?:dm|contact)(?:[{_JS_WS}]+(?:me|us))?|reach[{_JS_WS}]+(?:me|us|out(?:[{_JS_WS}]+to[{_JS_WS}]+(?:me|us))?)|(?:message|msg|ping|chat|find|add|follow|text)[{_JS_WS}]+(?:me|us))[{_JS_WS}]+(?:directly[{_JS_WS}]+)?(?:on|via|at)[{_JS_WS}]+(?:dis{'cord'}|tele{'gram'}|twit{'ter'}|insta{'gram'}|tik{'tok'}|linked{'in'}|sk{'ype'}|th{'reads'}|blue{'sky'}|bs{'ky'}|sig{'nal'}|whats{'app'}|we{'chat'}|snap{'chat'}|sl{'ack'}|x|tg|ig|wa)[{_JS_WS}]*:[{_JS_WS}]*\x40?[A-Za-z0-9_.-]{{2,32}}",
                ]
            ),
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "social_handle",
        re.compile(
            r"(?<![A-Za-z0-9._/%+-])\x40"
            r"(?!(?:media|keyframes|import|supports|layer|font-face|charset|page"
            r"|dataclass|abstractmethod|property|staticmethod|classmethod)(?![A-Za-z0-9_.-]))"
            r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,30}[A-Za-z0-9_])(?![A-Za-z0-9_])",
            re.IGNORECASE | re.ASCII,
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


    def test_phone_scanner_catches_unicode_whitespace_separators(self) -> None:
        phone_pattern = dict(FORBIDDEN_RULES)["phone_number"]
        area = "202"
        exch = "555"
        line = "0147"
        samples = [
            f"Call {area}\u00a0{exch}\u00a0{line}",
            f"Call {chr(43)}47\u202f{'9876'}\u202f{'5432'}",
            f"Call ({area})\u3000{exch}\u3000{line}",
            f"Call {area}{exch}{line}",
        ]
        for sample in samples:
            self.assertTrue(
                phone_pattern.search(sample),
                f"Sanitizer failed to catch synthetic phone pattern: {sample!r}",
            )

    def test_social_handle_scanner_catches_standalone_and_labeled_handles(self) -> None:
        rules = dict(FORBIDDEN_RULES)
        handle_pattern = rules["social_handle"]
        social_pattern = rules["booking_or_social_contact"]
        at = chr(64)
        standalone_samples = [
            f"DM {at}demo_founder",
            f"DM {at}media.team",
            f"Reach {at}page.ops",
            f"Reach out ({at}ops.team-01).",
            f"\u212a{at}demo_user\u0130",
            f"X:{at}alpha_dev",
            f"{at}media_ops",
        ]
        for sample in standalone_samples:
            self.assertTrue(
                handle_pattern.search(sample),
                f"Sanitizer failed to catch standalone handle: {sample!r}",
            )
        labeled_samples = [
            f"{'dis' + 'cord'}: ops_lead_01",
            f"-{'dis' + 'cord'} {'handle'}: demo_ops",
            f"-{'dis' + 'cord'} {'handle'}:\ndemo_ops",
            f"<!--{'insta' + 'gram'} {'handle'}: demo_ops-->",
            f"{'dis' + 'cord'} {'handle'}:\ndemo_ops",
            f"{'insta' + 'gram'} {'handle'}:\r\n  demo_ops",
            f"{'tele' + 'gram'} handle: demo_ops",
            f"{'t' + 'g'}: demo_ops_01",
            f"X {'handle'}: demo_ops",
            f"X\u00a0{'handle'}:\u00a0demo_ops",
            f"{'th' + 'reads'} {'handle'}: demo_ops",
            f"{'th' + 'reads'} {'handle'}:\n  demo_ops",
            f"DM me on {'th' + 'reads'}: demo_ops",
            f"Message me on {'sig' + 'nal'}: demo_ops.01",
            f"DM me on {'dis' + 'cord'}:\ndemo_ops",
            f"Message me on {'insta' + 'gram'}:\r\n  demo_ops",
            f"Reach out via {'sig' + 'nal'}:\ndemo_ops.01",
            f"Reach out to me via {'sig' + 'nal'}: demo_ops.01",
            f"Chat with me on {'sl' + 'ack'}: demo_ops",
            f"Connect with me {'on'} X: demo_ops",
            f"Get in touch via {'sig' + 'nal'}: demo_ops.01",
            f"Send me a message on {'th' + 'reads'}: demo_ops",
            f"--{'dis' + 'cord'} {'handle'}: demo_ops",
            f"--{'insta' + 'gram'} {'handle'}: demo_ops",
            f"--DM me on {'sl' + 'ack'}: demo_ops",
            f"{'sig' + 'nal'} {'handle'}: demo_ops.01",
            f"{'blue' + 'sky'} {'handle'}: demo_ops.bsky.social",
            f"{'sl' + 'ack'} {'handle'}: demo_ops",
        ]
        for sample in labeled_samples:
            self.assertTrue(
                social_pattern.search(sample),
                f"Sanitizer failed to catch labeled social handle: {sample!r}",
            )
        # Legitimate CSS at-rules, Python decorators, GitHub Actions pins, and Python/CSS syntax remain allowed
        for allowed in (
            f"{at}media (max-width: 640px) {{}}",
            f"{at}dataclass",
            f"{at}abstractmethod",
            f"uses: actions/checkout{at}v4",
            "overflow-x: auto;",
            "for t in threads:\n    t.start()",
            "for t in threads: t.start()",
            "threads: list[Thread] = []",
            ":root { --signal: red; }",
            f":root {{ --{'dis' + 'cord'}: rgb(88 101 242); }}",
            ":root { --tg: 12px; }",
            f"if {'dis' + 'cord'}:\n    print('ready')",
            "foo-wa: bar",
            "data-tg: ok",
            "# Exit on signal: SIGTERM",
            "Set limits on x: min=0, max=1",
            "Average latency on threads: 10 ms",
            "Error message on threads: timeout",
        ):
            self.assertIsNone(
                handle_pattern.search(allowed),
                f"Sanitizer false-positived on allowed syntax: {allowed!r}",
            )
            self.assertIsNone(
                social_pattern.search(allowed),
                f"Social sanitizer false-positived on allowed syntax: {allowed!r}",
            )


if __name__ == "__main__":
    unittest.main()
