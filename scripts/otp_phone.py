"""휴대폰의 구글 OTP 앱에 등록하고 로그인까지 해 본다 (DESIGN.md 19.3절).

    .venv\\Scripts\\python scripts\\otp_phone.py            # ben 으로 등록
    .venv\\Scripts\\python scripts\\otp_phone.py --again    # 이전 등록을 없애고 새로 등록

QR 안에 비밀 값이 있다. 창에만 띄우고 파일이나 터미널에 남기지 않는다. 화면을 캡처하지 말 것.
"""

from __future__ import annotations

import argparse
import base64
import io
import os
import sys

import lab

sys.path.append(str(lab.ROOT / "tests"))
import idp  # noqa: E402  본인확인 기관 모사

ROUTES = {"tenant-a": "route-T1", "tenant-b": "route-T2"}  # 중계 서버에 있는 경로
MESSAGES = {
    "OTP_INVALID": "숫자가 틀렸습니다. 휴대폰의 시간이 자동 설정인지도 확인하세요.",
    "OTP_USED": "방금 쓴 숫자입니다. 휴대폰에 새 숫자가 뜨면 입력하세요 (최대 30초).",
    "OTP_LOCKED": "여러 번 틀려서 15분 동안 막혔습니다.",
    "OTP_NOT_ENROLLED": "등록한 지 10분이 지났습니다. 창을 닫고 다시 실행하세요.",
    "BAD_REQUEST": "숫자 6자리를 입력하세요.",
}


class Registration:
    """등록과 로그인. 화면과 나눠 두어 시험할 수 있게 한다."""

    def __init__(self, actor: str, again: bool = False):
        self.actor, self.route = actor, ROUTES[lab.USERS[actor]]
        if again:
            idp.reset_otp(actor)

    def start(self) -> str:
        """등록 정보(otpauth 주소). 비밀 값이 들어 있고, 이때 한 번만 받을 수 있다."""
        reply = idp.enroll(self._ticket(), lab.issue_enroll_code(self.actor), self.route)
        if reply.status != 200:
            raise RuntimeError(reply.reason)
        return reply.body["otpauth_uri"]

    def confirm(self, code: str) -> str | None:
        """휴대폰에 뜬 숫자로 등록을 끝낸다. 성공하면 None, 아니면 사유 코드."""
        reply = idp.confirm(self._ticket(), code, self.route)
        return None if reply.status == 204 else reply.reason

    def login(self, code: str) -> str | None:
        """로그인하고 바로 로그아웃한다. 성공하면 None, 아니면 사유 코드."""
        reply = idp.enter(self._ticket(), code, self.route)
        if reply.status != 200:
            return reply.reason
        idp.call("POST", f"/{self.route}/auth/logout", cookie=reply.cookie)
        return None

    def _ticket(self) -> str:
        """대기표는 5분이라 사람이 쓰기에 짧다. 시도할 때마다 본인확인부터 다시 한다."""
        reply = idp.identify(idp.id_token(self.actor), self.route)
        if reply.status != 200:
            raise RuntimeError(reply.reason)
        return reply.body["ticket"]


def qr_png(uri: str) -> bytes:
    import segno

    out = io.BytesIO()
    segno.make(uri, error="m", micro=False).save(out, kind="png", scale=7, border=4)
    return out.getvalue()


class Window:
    def __init__(self, registration: Registration, uri: str):
        import tkinter as tk

        self.registration, self.step = registration, "confirm"
        self.root = root = tk.Tk()
        root.title(f"OTP 등록 - {registration.actor}")
        root.resizable(False, False)
        root.configure(bg="white", padx=24, pady=16)
        font = ("Malgun Gothic", 11)
        self.guide = tk.Label(root, bg="white", font=font, justify="left", wraplength=400,
                              text="1. 구글 OTP 앱에서 + 를 누르고 'QR 코드 스캔'을 고릅니다.\n2. 아래 QR 을 찍습니다.\n3. 앱에 뜬 6자리 숫자를 입력합니다.")
        self.guide.pack(anchor="w")
        self.photo = tk.PhotoImage(data=base64.b64encode(qr_png(uri)))
        self.qr = tk.Label(root, image=self.photo, bg="white")
        self.qr.pack()
        self.entry = tk.Entry(root, font=("Consolas", 22), width=8, justify="center")
        self.entry.pack(pady=8)
        self.button = tk.Button(root, text="확인", font=font, width=14, command=self.submit)
        self.button.pack()
        self.status = tk.Label(root, bg="white", fg="#b00020", font=font, wraplength=400)
        self.status.pack(pady=8)
        self.entry.bind("<Return>", lambda _: self.submit())
        self.entry.focus_set()

    def submit(self) -> None:
        if self.step == "done":
            self.root.destroy()
            return
        code = self.entry.get().replace(" ", "")
        self.entry.delete(0, "end")
        try:
            problem = (self.registration.confirm if self.step == "confirm" else self.registration.login)(code)
        except (OSError, RuntimeError) as e:
            problem = f"서버에 연결하지 못했습니다 ({e})"
        if problem:
            self.status.config(text=MESSAGES.get(problem, problem))
            return
        if self.step == "confirm":
            self.step = "login"
            self.qr.config(image="")  # 등록이 끝났으므로 비밀 값을 화면에서 지운다
            self.qr.pack_forget()
            self.photo = None
            self.guide.config(text="등록이 끝났습니다.\n\n휴대폰에 새 숫자가 뜨면(최대 30초) 입력해서 로그인해 보세요.\n방금 쓴 숫자로는 로그인되지 않습니다.")
            lab.log(f"{self.registration.actor} 등록 완료")
        else:
            self.step = "done"
            self.guide.config(text="로그인에 성공했습니다.\n실제 휴대폰의 숫자와 서버의 계산이 맞는 것을 확인했습니다.")
            self.entry.pack_forget()
            self.button.config(text="닫기")
            self.button.focus_set()
            lab.log(f"{self.registration.actor} 로그인 성공 (확인 뒤 바로 로그아웃)")
        self.status.config(text="")


def main() -> None:
    parser = argparse.ArgumentParser(description="휴대폰의 구글 OTP 앱에 등록")
    parser.add_argument("--actor", default="ben", choices=[a for a, t in lab.USERS.items() if t in ROUTES],
                        help="자동 시험이 로그인에 쓰는 사용자는 시험을 돌리면 등록이 지워진다. ben 은 그대로 남는다")
    parser.add_argument("--again", action="store_true", help="이전 등록을 없애고 새로 등록")
    args = parser.parse_args()
    os.chdir(lab.ROOT)
    try:
        registration = Registration(args.actor, args.again)
        uri = registration.start()
    except OSError:
        raise SystemExit("[lab] 중계 서버에 연결하지 못했습니다. python scripts/lab.py status 로 확인하세요")
    except RuntimeError as e:
        if str(e) == "OTP_ALREADY_ENROLLED":
            raise SystemExit(f"[lab] {args.actor} 는 이미 등록했습니다. 새로 등록하려면 --again 을 붙이세요")
        raise SystemExit(f"[lab] 등록을 시작하지 못했습니다: {e}")
    window = Window(registration, uri)
    del uri
    lab.log("창에 뜬 QR 을 구글 OTP 앱으로 찍으세요 (10분 안에)")
    window.root.mainloop()
    if window.step == "confirm":
        lab.log("등록을 끝내지 않고 닫았습니다. 이 QR 로는 로그인할 수 없습니다")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
