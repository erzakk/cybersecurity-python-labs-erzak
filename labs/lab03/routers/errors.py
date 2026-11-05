"""Перетворення помилок шару даних на HTTP-помилки."""

import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import HTTPException

from labs.lab03.repository import ConflictError, NotFoundError

logger = logging.getLogger(__name__)


@contextmanager
def http_errors() -> Iterator[None]:
    """404/409 для очікуваних помилок і 500 без технічних деталей для решти."""
    try:
        yield
    except NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except sqlite3.Error as exc:
        logger.exception("Помилка SQLite")
        raise HTTPException(
            status_code=500, detail="Внутрішня помилка роботи з базою даних"
        ) from exc
