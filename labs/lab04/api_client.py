"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)  # (з'єднання, очікування читання), секунди


class UnexpectedStatusError(Exception):
    """Сервіс відповів без HTTP-помилки, але зі статусом, відмінним від 200."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Неочікуваний HTTP-статус {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту.

    Ключ NVD_API_KEY читається під час виклику (не під час імпорту).
    Відсутнє, порожнє або складене з пробілів значення означає запуск без
    ключа; інакше ключ без крайніх пробілів передається в заголовку apiKey.
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str):
    """Виконує один GET-запит до NVD і повертає декодований JSON.

    Перенаправлення вимкнено, перевірка TLS залишається ввімкненою. Мережеві
    помилки, HTTP-помилки та помилку декодування JSON не перехоплює: їх
    обробляє main(). Статус, відмінний від 200, піднімає UnexpectedStatusError.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
