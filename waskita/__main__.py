"""Jalankan Waskita: python -m waskita"""
import uvicorn

from . import config as cfg


def main() -> None:
    print(f"Waskita: web http://localhost:{cfg.HTTP_PORT}  ·  syslog TCP :{cfg.SYSLOG_PORT}")
    uvicorn.run("waskita.web.app:app", host=cfg.HTTP_HOST, port=cfg.HTTP_PORT, log_level="warning")


if __name__ == "__main__":
    main()
