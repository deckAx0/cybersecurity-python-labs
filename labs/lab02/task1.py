import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PBKDF2_ALGORITHM = "sha256"
PBKDF2_ITERATIONS = 200_000
SALT_BYTES = 16
SESSION_TIMEOUT_SEC = 900

EMAIL_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _utcnow():
    return datetime.now(UTC)


class User:
    def __init__(self, username, email, role="user", active=True, password=None):
        self.username = username
        self.role = role
        self.active = active
        self.__password_hash = None
        self.__password_salt = None
        self.email = email
        if password is not None:
            self.set_password(password)

    @property
    def email(self):
        return self._email

    @email.setter
    def email(self, value):
        if not isinstance(value, str):
            raise TypeError("email має бути рядком")
        if not EMAIL_PATTERN.match(value):
            raise ValueError(f"некоректний формат email: {value!r}")
        self._email = value

    def set_password(self, password):
        if not isinstance(password, str) or not password:
            raise ValueError("пароль має бути непорожнім рядком")
        salt = os.urandom(SALT_BYTES)
        digest = hashlib.pbkdf2_hmac(
            PBKDF2_ALGORITHM, password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )
        self.__password_salt = salt
        self.__password_hash = digest

    def check_password(self, password):
        if self.__password_hash is None or self.__password_salt is None:
            return False
        if not isinstance(password, str):
            return False
        digest = hashlib.pbkdf2_hmac(
            PBKDF2_ALGORITHM,
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(digest, self.__password_hash)

    def deactivate(self):
        self.active = False

    def __str__(self):
        state = "active" if self.active else "inactive"
        return f"User(username={self.username!r}, role={self.role!r}, email={self.email!r}, {state})"


class Admin(User):
    def __init__(
        self,
        username,
        email,
        role="admin",
        active=True,
        password=None,
        permissions=None,
    ):
        super().__init__(username, email, role=role, active=active, password=password)
        self.permissions = set(permissions) if permissions else set()

    def grant_permission(self, permission):
        self.permissions.add(permission)

    def revoke_permission(self, permission):
        self.permissions.discard(permission)

    def has_permission(self, permission):
        return permission in self.permissions

    def __str__(self):
        rights = ", ".join(sorted(self.permissions)) or "—"
        return f"Admin(username={self.username!r}, email={self.email!r}, permissions=[{rights}])"


class Session:
    def __init__(self, ip, login_time=None):
        self.ip = ip
        self.login_time = login_time or _utcnow()
        self.last_activity = self.login_time

    def touch(self):
        self.last_activity = _utcnow()

    def is_active(self, timeout_sec):
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        return _utcnow() - self.last_activity < timedelta(seconds=timeout_sec)

    def __str__(self):
        return f"Session(ip={self.ip!r}, login_time={self.login_time.isoformat()})"


@dataclass(frozen=True)
class LogEntry:
    timestamp: datetime
    username: str
    action: str

    def __str__(self):
        return f"{self.timestamp.isoformat()} | {self.username} | {self.action}"


class AuditLog:
    def __init__(self):
        self.entries = []

    def add_log(self, username, action):
        self.entries.append(LogEntry(_utcnow(), username, action))

    def show_all(self):
        for entry in self.entries:
            print(entry)


class UserAccount:
    _ALLOWED_KEYS = ("user", "session", "audit")

    def __init__(self, user, session=None, audit=None):
        self.user = user
        self.session = session
        self.audit = audit if audit is not None else AuditLog()

    def login(self, username, password, ip):
        if not self.user.active or self.user.username != username:
            self.audit.add_log(username, "login_failure")
            return False
        if not self.user.check_password(password):
            self.audit.add_log(username, "login_failure")
            return False
        self.session = Session(ip)
        self.session.touch()
        self.audit.add_log(username, "login_success")
        return True

    def is_authenticated(self):
        if self.session is None:
            return False
        return self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self):
        if self.session is None:
            return False
        self.session = None
        self.audit.add_log(self.user.username, "logout")
        return True

    def __getitem__(self, key):
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key, value):
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        expected = {"user": User, "session": Session, "audit": AuditLog}[key]
        if value is not None and not isinstance(value, expected):
            raise TypeError(f"{key} має бути {expected.__name__}")
        setattr(self, key, value)
