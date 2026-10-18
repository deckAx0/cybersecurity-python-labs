import argparse
from datetime import timedelta

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

from .task1 import Admin, AuditLog, Session, User, UserAccount
from .task2 import add_scanner_arguments, config_from_args, configure_logging, execute


def _banner(title):
    print(f"\n========== {title} ==========")


def demo():
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME} | Варіант: {VARIANT_NUMBER}")

    _banner("Завдання 1. Модель користувача й облікового запису")
    user = User("alice", "alice@example.test", role="analyst", password="S3cur3!pass")
    account = UserAccount(user, audit=AuditLog())
    print(user)

    _banner("Успішний та невдалий вхід")
    print(
        "вхід з вірним паролем:", account.login("alice", "S3cur3!pass", "198.51.100.10")
    )
    print("is_authenticated:", account.is_authenticated())
    print(
        "вхід з невірним паролем:",
        account.login("alice", "wrong-pass", "198.51.100.10"),
    )

    _banner("Зміна email із валідацією")
    account["user"].email = "alice_new@example.test"
    print("новий email:", account["user"].email)
    try:
        account["user"].email = "bad email@@"
    except ValueError as error:
        print("відхилено:", error)

    _banner("Права адміністратора (наслідування)")
    admin = Admin("root", "root@example.test", permissions={"read"})
    admin.grant_permission("write")
    admin.grant_permission("audit")
    admin.revoke_permission("read")
    print(admin)
    print("has_permission('write'):", admin.has_permission("write"))
    print("has_permission('read'):", admin.has_permission("read"))

    _banner("Завершення сеансу за таймаутом")
    stale = Session("203.0.113.5")
    stale.last_activity = stale.last_activity - timedelta(seconds=1000)
    account["session"] = stale
    print("is_active(900):", account.is_authenticated())

    _banner("Вихід із системи")
    account.login("alice", "S3cur3!pass", "198.51.100.10")
    print("logout:", account.logout())
    print("is_authenticated після logout:", account.is_authenticated())

    _banner("Журнал подій AuditLog")
    account.audit.show_all()


def build_parser():
    parser = argparse.ArgumentParser(prog="labs.lab02.main")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Демонстрація ООП-моделі із Завдання 1")
    analyze = sub.add_parser("analyze", help="PII-сканер із Завдання 2 (варіант 13)")
    add_scanner_arguments(analyze)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        demo()
        return 0
    configure_logging()
    config = config_from_args(args)
    try:
        execute(config)
    except FileNotFoundError:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
