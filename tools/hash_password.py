#!/usr/bin/env python3
"""Gera VESTA_OWNER_PASSWORD_HASH sem colocar a senha no historico do shell."""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.security import hash_password  # noqa: E402


def main() -> None:
    password = getpass.getpass("Senha do dono da Vesta: ")
    confirmation = getpass.getpass("Repita a senha: ")
    if password != confirmation:
        raise SystemExit("as senhas nao conferem")
    print(hash_password(password))


if __name__ == "__main__":
    main()
