"""
data_source.py — Універсальний шар доступу до даних.

Дозволяє детектору аномалій підключатися або до CSV-файлу, або до
будь-якої підтримуваної SQL бази даних (PostgreSQL, MySQL) через
SQLAlchemy — без жодних змін у коді самого пайплайну (main.py).

Контракт очікуваних стовпців (див. config.REQUIRED_COLUMNS):
    timestamp, user, ip, query_type, table,
    rows_returned, duration_ms, cpu_usage_percent, memory_usage_mb
    (+ опційно is_anomaly — лише для режиму навчання/оцінки на розмічених даних)

Щоб підключити нову БД: заповніть DB_* змінні у .env (DB_ENGINE=postgresql
або mysql) і запускайте з --source db. Жодних змін коду не потрібно,
якщо у вашій таблиці є стовпці з контракту вище (за потреби перейменуйте
їх через SQL-запит у --query).
"""
import pandas as pd
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

import config


def get_engine() -> Engine:
    """Створює SQLAlchemy engine для налаштованої бази (Postgres/MySQL)."""
    return create_engine(config.get_db_url(), pool_pre_ping=True)


def load_audit_logs(source: str = None, csv_path: str = None,
                     table: str = None, query: str = None) -> pd.DataFrame:
    """Завантажує лог-записи з обраного джерела.

    Args:
        source:   "csv" або "db" (за замовчуванням — config.DATA_SOURCE)
        csv_path: шлях до CSV (за замовчуванням — config.CSV_PATH)
        table:    назва таблиці в БД (за замовчуванням — config.DB_LOGS_TABLE)
        query:    довільний SQL-запит замість читання цілої таблиці, напр.:
                  "SELECT * FROM raw_logs WHERE logged_at > NOW() - INTERVAL '1 day'"
    """
    source = (source or config.DATA_SOURCE).lower()

    if source == "csv":
        path = csv_path or config.CSV_PATH
        df = pd.read_csv(path)

    elif source == "db":
        engine = get_engine()
        if query:
            df = pd.read_sql(query, engine)
        else:
            tbl = table or config.DB_LOGS_TABLE
            df = pd.read_sql_table(tbl, engine)

    else:
        raise ValueError(f"Невідоме джерело даних: {source!r}. Очікується 'csv' або 'db'.")

    missing = [c for c in config.REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(
            f"У джерелі даних відсутні обов'язкові стовпці: {missing}.\n"
            f"Очікувана схема: {config.REQUIRED_COLUMNS}\n"
            f"Порада: якщо стовпці називаються інакше, використайте --query з "
            f"SQL-аліасами (SELECT col_x AS user, ...)."
        )
    return df


def write_raw_logs(df: pd.DataFrame, table: str = None, if_exists: str = "append") -> int:
    """Записує (сирі) лог-записи у таблицю БД.

    Замінює стару логіку db_uploader.py (яка була жорстко прив'язана до
    psycopg2/Postgres) — тепер працює для будь-якої підтримуваної СКБД
    через один і той самий SQLAlchemy engine.
    """
    engine = get_engine()
    tbl = table or config.DB_LOGS_TABLE
    df.to_sql(tbl, engine, if_exists=if_exists, index=False,
              method="multi", chunksize=1000)
    return len(df)


def write_anomaly_results(results_df: pd.DataFrame, table: str = None,
                           if_exists: str = "append") -> int:
    """Записує результати LLM-аналізу назад у БД (напр. таблиця anomaly_results),
    щоб їх могли читати інші системи (дашборди, SIEM, тощо)."""
    engine = get_engine()
    tbl = table or config.DB_RESULTS_TABLE
    results_df.to_sql(tbl, engine, if_exists=if_exists, index=False,
                       method="multi", chunksize=500)
    return len(results_df)
