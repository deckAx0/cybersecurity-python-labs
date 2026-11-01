from typing import Literal, get_args

APP_TITLE = "Реєстр ризиків хмарної конфігурації"
APP_VERSION = "1.0.0"
RECORD_TITLE_PREFIX = "Знахідка хмарного аудиту"
CATEGORY_NAMES = ("iam", "storage", "network")

VALUE_UNIT = "score"
VALUE_MIN = 0.0
VALUE_MAX = 10.0
VALUE_THRESHOLD = 7.0

Status = Literal["new", "in_progress", "done"]
ALLOWED_STATUSES = get_args(Status)

CATEGORY_NAME_MIN = 2
CATEGORY_NAME_MAX = 40
CODE_MIN = 3
CODE_MAX = 40
TITLE_MIN = 3
TITLE_MAX = 120

DEFAULT_LIMIT = 20
MIN_LIMIT = 1
MAX_LIMIT = 100
MIN_OFFSET = 0
Q_MIN_LENGTH = 1
Q_MAX_LENGTH = 120

MIN_BULK = 1
MAX_BULK = 100

SEED_CATEGORY_COUNT = 3
SEED_RECORD_COUNT = 8

DESCRIPTION = (
    "Навчальний сервіс обліку знахідок аудиту хмарної конфігурації "
    "(варіант 13). Категорія визначає напрям перевірки "
    f"({', '.join(CATEGORY_NAMES)}), value — навчальну оцінку ризику "
    f"знахідки в одиницях `{VALUE_UNIT}` від {VALUE_MIN} до {VALUE_MAX} "
    "включно, status — стан опрацювання "
    f"({', '.join(ALLOWED_STATUSES)}). Знахідки з value ≥ {VALUE_THRESHOLD} "
    "перевищують поріг реагування: їх можна вибрати через "
    f"`GET /records?min_value={VALUE_THRESHOLD}`."
)
