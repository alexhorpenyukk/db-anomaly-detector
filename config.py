"""
config.py — Централізована конфігурація системи.

Усі секрети та параметри середовища завантажуються з .env
(див. .env.example для шаблону). Жодних паролів чи API-ключів у коді.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent

# ── Джерело даних ──────────────────────────────────────────────────
DATA_SOURCE = os.environ.get("DATA_SOURCE", "csv").lower()  # "csv" | "db"
CSV_PATH = os.environ.get("CSV_PATH", "database_audit_logs.csv")

DB_ENGINE = os.environ.get("DB_ENGINE", "postgresql").lower()  # "postgresql" | "mysql"
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PORT = os.environ.get("DB_PORT", "5432" if DB_ENGINE == "postgresql" else "3306")
DB_NAME = os.environ.get("DB_NAME", "db_security_monitor")
DB_USER = os.environ.get("DB_USER", "postgres")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_LOGS_TABLE = os.environ.get("DB_LOGS_TABLE", "raw_logs")
DB_RESULTS_TABLE = os.environ.get("DB_RESULTS_TABLE", "anomaly_results")


def get_db_url() -> str:
    """Будує SQLAlchemy connection string для обраної СКБД (Postgres або MySQL).

    Підтримка інших СКБД (SQLite, MSSQL, Oracle тощо) — додається сюди
    однією гілкою, без змін решти пайплайну, бо все читання/запис
    відбувається через SQLAlchemy engine у data_source.py.
    """
    if not DB_PASSWORD:
        raise RuntimeError(
            "DB_PASSWORD не встановлено. Задайте його у файлі .env "
            "(див. .env.example). Ніколи не зберігайте паролі в коді."
        )
    if DB_ENGINE == "postgresql":
        return f"postgresql+psycopg2://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    elif DB_ENGINE == "mysql":
        return f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    else:
        raise ValueError(
            f"Непідтримуваний DB_ENGINE: {DB_ENGINE!r}. Очікується 'postgresql' або 'mysql'."
        )


# ── Gemini / LLM ─────────────────────────────────────────────────────
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
MAX_LLM_LOGS = int(os.environ.get("MAX_LLM_LOGS", "5"))
LLM_SLEEP_SEC = float(os.environ.get("LLM_SLEEP_SEC", "4"))


def require_gemini_key():
    if not GEMINI_API_KEY:
        raise RuntimeError(
            "GEMINI_API_KEY не встановлено. Задайте його у файлі .env або запустіть:\n"
            '  export GEMINI_API_KEY="AIza..."'
        )


# ── Модель / артефакти ────────────────────────────────────────────────
MODEL_DIR = Path(os.environ.get("MODEL_DIR", BASE_DIR / "models"))
MODEL_DIR.mkdir(exist_ok=True)

# ── Звіт ───────────────────────────────────────────────────────────────
REPORT_PATH = os.environ.get("REPORT_PATH", "anomaly_report.html")

# ── Контракт схеми даних ────────────────────────────────────────────────
# Будь-яке джерело (CSV-файл або таблиця/запит у БД) має повертати
# щонайменше ці стовпці. 'is_anomaly' — опційний, потрібен лише для
# режиму навчання/оцінки на розмічених даних.
REQUIRED_COLUMNS = [
    "timestamp", "user", "ip", "query_type", "table",
    "rows_returned", "duration_ms", "cpu_usage_percent", "memory_usage_mb",
]
