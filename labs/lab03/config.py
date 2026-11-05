"""Параметри варіанта 6: облік подій поштової безпеки."""

from typing import Final, Literal, get_args

VARIANT_NUMBER: Final = 6

APP_TITLE: Final = "Облік подій поштової безпеки"
APP_DESCRIPTION: Final = (
    "Навчальний Web API (ЛР №3, варіант 6) для обліку підсумків перевірки "
    "повідомлень електронної пошти. **Категорія** (`phishing`, "
    "`malicious_attachment`, `spam`) визначає тип події. **Запис** описує "
    "одне спостереження: поле `value` — кількість виявлених подій у "
    "спостереженні (одиниця вимірювання — `events`, ціле число не менше 0), "
    "`status` — стан опрацювання спостереження (`new`, `in_progress`, "
    "`done`). Орієнтовний поріг для аналізу — 10 подій; він довідковий і "
    "не перевіряється логікою API. Усі дані навчальні."
)

UNIT: Final = "events"
THRESHOLD: Final = 10
MIN_VALUE: Final = 0

# Верхня межа цілих чисел SQLite (64-бітне знакове ціле). Без неї надто
# велике число спричинило б OverflowError і відповідь 500 замість 422.
MAX_INT: Final = 2**63 - 1

RecordStatus = Literal["new", "in_progress", "done"]
STATUSES: Final = get_args(RecordStatus)

MAX_BATCH_SIZE: Final = 100
DEFAULT_LIMIT: Final = 20
MAX_LIMIT: Final = 100
