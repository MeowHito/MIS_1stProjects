#!/usr/bin/env python3
"""ฮารุ (Haru) — ผู้ช่วยเสียงสำหรับสั่งงานเครื่องมือตรวจสอบความปลอดภัย

การใช้งาน:
  python haru.py                 # โหมดเสียง (ต้องมีไมโครโฟน + SpeechRecognition + PyAudio)
  python haru.py --text          # โหมดพิมพ์ (ไม่ต้องมีไมค์ — ใช้ทดสอบได้)
  python haru.py --once "ฮารุ รันเทสให้หน่อย"   # สั่งครั้งเดียวแล้วจบ
  python haru.py --lang en-US    # เปลี่ยนภาษาถอดเสียง (ค่าเริ่มต้น th-TH)

พูดคำปลุก 'ฮารุ' ตามด้วยคำสั่ง เช่น:
  'ฮารุ รันเทสให้หน่อย' · 'ฮารุ เปิด google chrome' · 'ฮารุ เปิดรายงาน' · 'ฮารุ หยุด'
"""

from __future__ import annotations

import argparse
import sys

from security_audit.assistant import Haru
from security_audit.config import ScanConfig


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="ฮารุ (Haru) voice assistant")
    p.add_argument("--text", action="store_true", help="โหมดพิมพ์แทนเสียง")
    p.add_argument("--once", metavar="CMD", help="สั่งครั้งเดียวแล้วออก")
    p.add_argument("--lang", default="th-TH", help="ภาษาถอดเสียง (เช่น th-TH, en-US)")
    args = p.parse_args(argv)

    haru = Haru(ScanConfig(), lang=args.lang)

    print("=" * 56)
    print("  🌸 ฮารุ (Haru) — Voice Assistant")
    print("=" * 56)

    if args.once:
        haru.handle_utterance(args.once, require_wake=False)
        return 0
    if args.text:
        haru.run_text()
        return 0
    haru.run_voice()
    return 0


if __name__ == "__main__":
    sys.exit(main())
