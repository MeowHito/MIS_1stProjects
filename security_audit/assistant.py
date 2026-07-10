"""ฮารุ (Haru) — a voice-controlled assistant for the security audit toolkit.

Say the wake word "ฮารุ" / "Haru" followed by a command and Haru performs it:
  * "ฮารุ รันเทสให้หน่อย"        -> run the security scan on targets.txt
  * "ฮารุ เปิด google chrome"     -> open Chrome
  * "ฮารุ เปิดรายงาน"            -> open the latest HTML report
  * "ฮารุ เพิ่มเป้าหมาย example.com" -> add a URL to targets.txt
  * "ฮารุ คะแนนล่าสุด"           -> speak the last security score
  * "ฮารุ ช่วยเหลือ"             -> list what Haru can do
  * "ฮารุ หยุด"                 -> quit

Design goals:
  * Works WITHOUT a microphone (``--text`` mode) and WITHOUT OpenAI.
  * Speech-to-text: OpenAI Whisper if a key is set, else Google's free Web
    Speech API via the SpeechRecognition package (needs a mic + PyAudio).
  * Intent parsing: OpenAI when available (flexible natural language), else a
    Thai/English keyword matcher.
  * Actions are a fixed ALLOWLIST — Haru never runs arbitrary shell commands.
  * Text-to-speech: macOS ``say`` (Thai voice) when available, else prints.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import webbrowser

from .config import ScanConfig
from .llm import LLMClient

WAKE_WORDS = ("ฮารุ", "haru", "ฮะรุ", "ฮาลุ", "หารุ")

# Friendly aliases (spoken name -> real macOS application name). This is only a
# convenience map; Haru can open ANY installed GUI app, not just these. Launching
# an application via `open -a` cannot run arbitrary shell, so it stays safe.
APP_ALIASES = {
    "chrome": "Google Chrome",
    "google chrome": "Google Chrome",
    "โครม": "Google Chrome",
    "กูเกิลโครม": "Google Chrome",
    "edge": "Microsoft Edge",
    "microsoft edge": "Microsoft Edge",
    "เอดจ์": "Microsoft Edge",
    "firefox": "Firefox",
    "ไฟร์ฟอกซ์": "Firefox",
    "brave": "Brave Browser",
    "safari": "Safari",
    "ซาฟารี": "Safari",
    "finder": "Finder",
    "ไฟน์เดอร์": "Finder",
    "terminal": "Terminal",
    "เทอร์มินอล": "Terminal",
    "vscode": "Visual Studio Code",
    "vs code": "Visual Studio Code",
    "code": "Visual Studio Code",
    "line": "LINE",
    "spotify": "Spotify",
    "notes": "Notes",
    "โน้ต": "Notes",
    "calculator": "Calculator",
    "เครื่องคิดเลข": "Calculator",
}

# Filler words stripped when guessing an app name from a keyword command.
_APP_FILLER = ("เปิด", "โปรแกรม", "แอป", "แอพ", "ให้", "หน่อย", "ที", "ที่",
               "หน่อยค่ะ", "ด้วย", "open", "launch", "app", "the", "please")

# The catalogue of intents, described to the LLM router.
INTENT_HELP = [
    ("run_scan", "รันการทดสอบความปลอดภัยของเว็บใน targets.txt / run the security scan"),
    ("open_app", "เปิดโปรแกรมใดก็ได้ที่ติดตั้งไว้ เช่น chrome, microsoft edge, firefox, safari, finder, vscode, spotify / open any installed app"),
    ("open_url", "เปิดเว็บไซต์ตาม URL ที่พูด / open a website URL"),
    ("open_report", "เปิดรายงานผลการสแกนล่าสุด / open the latest report"),
    ("add_target", "เพิ่ม URL ลงใน targets.txt / add a target URL"),
    ("list_targets", "อ่านรายการเป้าหมายทั้งหมด / list scan targets"),
    ("last_score", "บอกคะแนนความปลอดภัยล่าสุด / say the last security score"),
    ("help", "บอกว่าฮารุทำอะไรได้บ้าง / list capabilities"),
    ("stop", "ออกจากโปรแกรม / quit"),
]

URL_RE = re.compile(r"((?:https?://)?[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+[^\s]*)", re.I)


class Haru:
    def __init__(self, config: ScanConfig | None = None, *, lang: str = "th-TH") -> None:
        self.config = config or ScanConfig()
        self.lang = lang
        self.llm = LLMClient(self.config.openai_api_key, self.config.llm_model)
        self.repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self._is_mac = platform.system() == "Darwin"
        self._say_voice = self._detect_thai_voice() if self._is_mac else ""

    # -- speech output -----------------------------------------------------
    def _detect_thai_voice(self) -> str:
        try:
            out = subprocess.run(
                ["say", "-v", "?"], capture_output=True, text=True, timeout=5
            ).stdout
            for line in out.splitlines():
                if line.split() and ("th_TH" in line or "Kanya" in line):
                    return line.split()[0]
        except Exception:
            pass
        return ""

    def speak(self, text: str) -> None:
        print(f"🌸 ฮารุ: {text}")
        if self._is_mac and shutil.which("say"):
            try:
                cmd = ["say"]
                if self._say_voice:
                    cmd += ["-v", self._say_voice]
                cmd.append(text)
                subprocess.run(cmd, timeout=30)
                return
            except Exception:
                pass
        # Cross-platform best-effort TTS.
        try:
            import pyttsx3  # type: ignore

            engine = pyttsx3.init()
            engine.say(text)
            engine.runAndWait()
        except Exception:
            pass  # already printed above

    # -- speech input ------------------------------------------------------
    def mic_available(self) -> tuple[bool, str]:
        try:
            import speech_recognition as sr  # noqa: F401
        except Exception as exc:
            return False, f"ยังไม่ได้ติดตั้ง SpeechRecognition ({exc})"
        try:
            import pyaudio  # noqa: F401
        except Exception as exc:
            return False, f"ยังไม่ได้ติดตั้ง PyAudio ({exc})"
        return True, ""

    def listen_once(self) -> str:
        """Capture one utterance from the mic and transcribe it to text."""
        import speech_recognition as sr

        rec = sr.Recognizer()
        with sr.Microphone() as source:
            rec.adjust_for_ambient_noise(source, duration=0.5)
            print("🎙️  (กำลังฟัง... พูดได้เลย)")
            audio = rec.listen(source, timeout=8, phrase_time_limit=12)

        # Prefer OpenAI Whisper when a key is configured; else Google (free).
        if self.config.openai_api_key:
            try:
                return rec.recognize_whisper_api(
                    audio, api_key=self.config.openai_api_key
                )
            except Exception:
                pass
        try:
            return rec.recognize_google(audio, language=self.lang)
        except sr.UnknownValueError:
            return ""
        except Exception as exc:
            print(f"   (STT error: {exc})")
            return ""

    # -- intent routing ----------------------------------------------------
    @staticmethod
    def strip_wake_word(text: str) -> tuple[bool, str]:
        t = text.strip()
        low = t.lower()
        for w in WAKE_WORDS:
            if low.startswith(w):
                return True, t[len(w):].strip(" ,.:;-")
        # Allow the wake word anywhere near the start.
        for w in WAKE_WORDS:
            if w in low[:12]:
                idx = low.find(w) + len(w)
                return True, t[idx:].strip(" ,.:;-")
        return False, t

    def parse_intent(self, command: str) -> dict:
        """Return {action, args, reply}. Uses the LLM if available, else keywords."""
        command = command.strip()
        if not command:
            return {"action": "none", "args": {}, "reply": ""}

        if self.llm.available:
            catalogue = "\n".join(f"- {a}: {d}" for a, d in INTENT_HELP)
            system = (
                "You are Haru (ฮารุ), a Thai voice assistant for a web security "
                "audit tool. Map the user's utterance to exactly one allowed action. "
                "Never invent actions outside the list."
            )
            prompt = (
                f"Allowed actions:\n{catalogue}\n\n"
                f'User said (Thai or English): "{command}"\n'
                "Extract the action and any argument (a URL for open_url/add_target, "
                "an app name for open_app). Reply in warm, short Thai in the 'reply' "
                "field acknowledging what you will do.\n"
                'Return JSON: {"action": "...", "args": {"url": "", "app": ""}, "reply": "..."}'
            )
            data = self.llm.chat_json(prompt, system=system, max_tokens=200)
            if data.get("action") in {a for a, _ in INTENT_HELP}:
                data.setdefault("args", {})
                data.setdefault("reply", "")
                return data
        return self._keyword_intent(command)

    def _keyword_intent(self, command: str) -> dict:
        low = command.lower()

        def has(*kw):
            return any(k in low for k in kw)

        # Order: most specific first.
        if has("หยุด", "ออก", "เลิก", "บาย", "stop", "exit", "quit", "bye"):
            return {"action": "stop", "args": {}, "reply": "แล้วเจอกันใหม่นะคะ 🌸"}
        if has("ช่วยเหลือ", "ทำอะไรได้", "คำสั่ง", "help", "commands"):
            return {"action": "help", "args": {}, "reply": ""}
        if has("รายงาน", "report", "ผลลัพธ์"):
            return {"action": "open_report", "args": {}, "reply": "กำลังเปิดรายงานให้นะคะ"}
        if has("เพิ่มเป้าหมาย", "เพิ่ม target", "add target", "เพิ่มเว็บ"):
            m = URL_RE.search(command)
            return {
                "action": "add_target",
                "args": {"url": m.group(1) if m else ""},
                "reply": "เพิ่มเป้าหมายให้แล้วค่ะ",
            }
        if has("เป้าหมาย", "targets", "รายการเว็บ"):
            return {"action": "list_targets", "args": {}, "reply": ""}
        if has("คะแนน", "score", "ผลคะแนน"):
            return {"action": "last_score", "args": {}, "reply": ""}
        if has("รันเทส", "รันเทสต์", "เทส", "เทสต์", "สแกน", "ตรวจสอบ", "run", "scan", "test", "audit"):
            return {"action": "run_scan", "args": {}, "reply": "เริ่มรันการทดสอบให้แล้วนะคะ"}
        if has("เปิด", "open", "launch"):
            # A URL wins over an app name.
            m = URL_RE.search(command)
            if m:
                return {
                    "action": "open_url",
                    "args": {"url": m.group(1)},
                    "reply": "กำลังเปิดเว็บให้นะคะ",
                }
            # Known alias mentioned anywhere in the phrase.
            for spoken, appname in APP_ALIASES.items():
                if spoken in low:
                    return {
                        "action": "open_app",
                        "args": {"app": appname},
                        "reply": f"กำลังเปิด {appname} ให้นะคะ",
                    }
            # Otherwise, guess the app name from the remaining words.
            guess = self._guess_app_name(command)
            if guess:
                return {
                    "action": "open_app",
                    "args": {"app": guess},
                    "reply": f"กำลังเปิด {guess} ให้นะคะ",
                }
        return {
            "action": "unknown",
            "args": {},
            "reply": "ขอโทษค่ะ ฮารุยังไม่เข้าใจคำสั่งนี้ ลองพูดว่า 'ฮารุ ช่วยเหลือ' ดูนะคะ",
        }

    # -- actions (ALLOWLIST) ----------------------------------------------
    def execute(self, intent: dict) -> bool:
        """Perform the action. Returns False when Haru should stop."""
        action = intent.get("action", "none")
        args = intent.get("args", {}) or {}
        reply = intent.get("reply", "")

        if action == "none":
            return True
        if action == "stop":
            self.speak(reply or "ปิดฮารุแล้วนะคะ")
            return False
        if action == "help":
            self._action_help()
            return True
        if reply:
            self.speak(reply)

        if action == "run_scan":
            self._action_run_scan()
        elif action == "open_app":
            self._action_open_app(args.get("app", ""))
        elif action == "open_url":
            self._action_open_url(args.get("url", ""))
        elif action == "open_report":
            self._action_open_report()
        elif action == "add_target":
            self._action_add_target(args.get("url", ""))
        elif action == "list_targets":
            self._action_list_targets()
        elif action == "last_score":
            self._action_last_score()
        elif action == "unknown":
            if not reply:
                self.speak("ฮารุยังไม่เข้าใจคำสั่งนี้ค่ะ")
        return True

    def _action_help(self) -> None:
        self.speak("ฮารุทำสิ่งเหล่านี้ได้ค่ะ:")
        lines = [
            "• 'ฮารุ รันเทสให้หน่อย' — รันการทดสอบความปลอดภัย",
            "• 'ฮารุ เปิด microsoft edge' — เปิดโปรแกรมใดก็ได้ที่ติดตั้งไว้ (chrome/edge/firefox/safari/vscode/spotify...)",
            "• 'ฮารุ เปิดรายงาน' — เปิดรายงานผลล่าสุด",
            "• 'ฮารุ เปิดเว็บ example.com' — เปิดเว็บไซต์",
            "• 'ฮารุ เพิ่มเป้าหมาย example.com' — เพิ่ม URL ลง targets.txt",
            "• 'ฮารุ เป้าหมายมีอะไรบ้าง' — อ่านรายการเป้าหมาย",
            "• 'ฮารุ คะแนนล่าสุด' — บอกคะแนนความปลอดภัยล่าสุด",
            "• 'ฮารุ หยุด' — ปิดฮารุ",
        ]
        for ln in lines:
            print("   " + ln)

    def _action_run_scan(self) -> None:
        script = os.path.join(self.repo_root, "audit.py")
        print("   ▶ running: python audit.py")
        try:
            subprocess.run([sys.executable, script], cwd=self.repo_root)
            self.speak("รันการทดสอบเสร็จแล้วค่ะ เปิดรายงานได้เลยนะคะ")
        except Exception as exc:
            self.speak(f"รันไม่สำเร็จค่ะ: {exc}")

    @staticmethod
    def _guess_app_name(command: str) -> str:
        """Strip wake/filler words to guess the app name from a spoken command."""
        words = re.split(r"\s+", command.strip())
        kept = [w for w in words if w.lower() not in _APP_FILLER and w not in WAKE_WORDS]
        return " ".join(kept).strip(" ,.:;-")

    def _action_open_app(self, appname: str) -> None:
        if not appname:
            self.speak("ไม่แน่ใจว่าจะเปิดโปรแกรมอะไรค่ะ")
            return
        # Resolve a friendly alias ("edge" -> "Microsoft Edge") if we know one;
        # otherwise use the spoken name as-is. Launching a GUI app is safe.
        appname = APP_ALIASES.get(appname.strip().lower(), appname.strip())
        try:
            if self._is_mac:
                # `open -a` returns non-zero if the app isn't installed.
                res = subprocess.run(
                    ["open", "-a", appname], capture_output=True, text=True
                )
                if res.returncode != 0:
                    self.speak(
                        f"หาโปรแกรม {appname} ในเครื่องไม่เจอค่ะ "
                        "ลองบอกชื่อให้ตรงกับที่ติดตั้งไว้ดูนะคะ"
                    )
                else:
                    self.speak(f"เปิด {appname} ให้แล้วค่ะ")
            elif shutil.which("xdg-open"):
                subprocess.run(["xdg-open", appname], check=False)
            else:
                self.speak("ระบบนี้ยังเปิดโปรแกรมให้อัตโนมัติไม่ได้ค่ะ")
        except Exception as exc:
            self.speak(f"เปิดไม่สำเร็จค่ะ: {exc}")

    def _action_open_url(self, url: str) -> None:
        if not url:
            self.speak("ไม่พบ URL ที่จะเปิดค่ะ")
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        webbrowser.open(url)

    def _action_open_report(self) -> None:
        path = os.path.join(self.repo_root, self.config.report_path)
        if not os.path.exists(path):
            self.speak("ยังไม่มีรายงานค่ะ ลองรันเทสก่อนนะคะ")
            return
        webbrowser.open("file://" + path)

    def _action_add_target(self, url: str) -> None:
        if not url:
            self.speak("ไม่พบ URL ที่จะเพิ่มค่ะ")
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        tpath = os.path.join(self.repo_root, "targets.txt")
        existing = []
        if os.path.exists(tpath):
            with open(tpath, encoding="utf-8") as fh:
                existing = [ln.strip() for ln in fh if ln.strip()]
        if url in existing:
            self.speak("เป้าหมายนี้มีอยู่แล้วค่ะ")
            return
        # Rewrite cleanly so a missing trailing newline can't merge two URLs.
        with open(tpath, "w", encoding="utf-8") as fh:
            fh.write("\n".join(existing + [url]) + "\n")
        self.speak(f"เพิ่ม {url} เรียบร้อยค่ะ")

    def _action_list_targets(self) -> None:
        tpath = os.path.join(self.repo_root, "targets.txt")
        if not os.path.exists(tpath):
            self.speak("ยังไม่มีเป้าหมายค่ะ")
            return
        with open(tpath, encoding="utf-8") as fh:
            targets = [ln.strip() for ln in fh if ln.strip()]
        if not targets:
            self.speak("ยังไม่มีเป้าหมายค่ะ")
            return
        self.speak(f"มีเป้าหมาย {len(targets)} รายการค่ะ")
        for t in targets:
            print("   • " + t)

    def _action_last_score(self) -> None:
        db = os.path.join(self.repo_root, self.config.history_db)
        if not os.path.exists(db):
            self.speak("ยังไม่มีประวัติการสแกนค่ะ ลองรันเทสก่อนนะคะ")
            return
        try:
            import sqlite3

            con = sqlite3.connect(db)
            row = con.execute(
                "SELECT target, score, scanned_at FROM scans ORDER BY id DESC LIMIT 1"
            ).fetchone()
            con.close()
            if row:
                self.speak(f"คะแนนล่าสุดของ {row[0]} คือ {row[1]} เต็ม 100 ค่ะ")
            else:
                self.speak("ยังไม่มีข้อมูลคะแนนค่ะ")
        except Exception as exc:
            self.speak(f"อ่านคะแนนไม่สำเร็จค่ะ: {exc}")

    # -- loops -------------------------------------------------------------
    def handle_utterance(self, text: str, *, require_wake: bool = True) -> bool:
        if not text.strip():
            return True
        woke, command = self.strip_wake_word(text)
        if require_wake and not woke:
            print(f"   (ข้าม: ไม่มีคำปลุก 'ฮารุ' — ได้ยิน: {text!r})")
            return True
        if not command:
            self.speak("ค่ะ ให้ฮารุช่วยอะไรดีคะ?")
            return True
        print(f"   🧠 เข้าใจว่า: {command!r}")
        intent = self.parse_intent(command)
        return self.execute(intent)

    def run_voice(self) -> None:
        ok, reason = self.mic_available()
        if not ok:
            self.speak(f"ยังใช้ไมค์ไม่ได้ค่ะ ({reason}) — สลับไปโหมดพิมพ์แทนนะคะ")
            self.run_text()
            return
        engine = "OpenAI Whisper" if self.config.openai_api_key else "Google STT (ฟรี)"
        brain = "AI" if self.llm.available else "keyword"
        self.speak(
            f"สวัสดีค่ะ ฮารุพร้อมแล้ว (ถอดเสียงด้วย {engine}, เข้าใจคำสั่งแบบ {brain}). "
            "พูดว่า 'ฮารุ' ตามด้วยคำสั่งได้เลยค่ะ"
        )
        while True:
            try:
                text = self.listen_once()
                if not text:
                    continue
                print(f"👂 ได้ยิน: {text}")
                if not self.handle_utterance(text, require_wake=True):
                    break
            except KeyboardInterrupt:
                self.speak("ปิดฮารุแล้วนะคะ")
                break
            except Exception as exc:
                print(f"   (error: {exc})")

    def run_text(self) -> None:
        brain = "AI" if self.llm.available else "keyword"
        self.speak(
            f"โหมดพิมพ์ (เข้าใจคำสั่งแบบ {brain}). พิมพ์คำสั่งได้เลย เช่น "
            "'ฮารุ รันเทสให้หน่อย' หรือพิมพ์ 'ฮารุ หยุด' เพื่อออกค่ะ"
        )
        while True:
            try:
                text = input("⌨️  คุณ: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                self.speak("ปิดฮารุแล้วนะคะ")
                break
            if not text:
                continue
            # In text mode the wake word is optional for convenience.
            if not self.handle_utterance(text, require_wake=False):
                break
