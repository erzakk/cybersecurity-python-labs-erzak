"""Консольна утиліта: запис CVE з NVD (або локального файла) і JSON-звіт."""

import argparse
import json
import re
import sys
from pathlib import Path

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_arg(value: str) -> str:
    """Перевіряє повний збіг ідентифікатора із шаблоном (регістр важливий)."""
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "очікується формат CVE-РРРР-NNNN (чотири й більше цифр)"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(description="Перегляд запису CVE з NVD")
    parser.add_argument("--cve", required=True, type=_cve_arg, help="ідентифікатор")
    parser.add_argument("--input", help="шлях до локальної відповіді NVD (JSON)")
    return parser


def load_response(path: str | Path):
    """Читає UTF-8 JSON-файл із відповіддю NVD."""
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def _error(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    """Точка входу: повертає код завершення 0, 1 або 2."""
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not 1 <= VARIANT_NUMBER <= 15
    ):
        print("Помилка: номер варіанта має бути цілим від 1 до 15", file=sys.stderr)
        return 2
    args = build_parser().parse_args(argv)

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except requests.exceptions.Timeout:
        return _error("Помилка: перевищено час очікування відповіді NVD")
    except requests.exceptions.ConnectionError:
        return _error("Помилка: не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        return _error(f"Помилка: NVD повернув HTTP-помилку (статус {status})")
    except api_client.UnexpectedStatusError as exc:
        return _error(f"Помилка: неочікуваний HTTP-статус {exc.status_code}")
    except UnicodeDecodeError:
        return _error("Помилка: файл не є коректним UTF-8")
    except ValueError:  # json.JSONDecodeError і requests JSONDecodeError
        return _error("Помилка: відповідь не є коректним JSON")
    except requests.exceptions.RequestException:
        return _error("Помилка: не вдалося виконати запит до NVD")
    except OSError:  # RequestException теж OSError, тому цей блок останній
        return _error("Помилка: не вдалося прочитати файл відповіді")

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        return _error(f"Помилка перевірки даних: {exc}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
