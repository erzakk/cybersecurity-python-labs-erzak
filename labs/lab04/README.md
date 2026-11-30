# Лабораторна робота №4. Web API NVD та автоматизоване тестування

Консольна утиліта шукає запис про вразливість за ідентифікатором CVE
(NVD CVE API 2.0 або локальний JSON-файл), застосовує правило варіанта й
друкує JSON-звіт.

## Варіант

**Варіант 6** (`shared/student.py`, `VARIANT_NUMBER = 6`).
Правило: `score >= 7.0` **і** `cvssData["integrityImpact"] == "HIGH"` у
тій самій вибраній оцінці CVSS v3.1 → `review`.

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install requests pytest ruff
pip freeze > requirements.txt     # збережіть попередні пакети й нові версії
```

Потрібен Python 3.12+. Усі команди виконуйте з кореня репозиторію.

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один ручний запит до NVD (лише за потреби, без циклів і пакетів):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ NVD передається через змінну середовища `NVD_API_KEY`
(заголовок `apiKey`, не в URL).

Коди завершення: `0` — звіт сформовано (зокрема `not_found`,
`insufficient_data`); `1` — помилка отримання, читання чи перевірки даних;
`2` — неправильні аргументи або номер варіанта.

## Формат звіту

Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`,
`score`, `score_source`, `vector`, `rule` (`threshold`, `field`, `expected`),
`observed`, `decision`. Відсутні значення — `null`.
`decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` забороняє справжні
запити Requests і видаляє `NVD_API_KEY` перед кожним тестом.
