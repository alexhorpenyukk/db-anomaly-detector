"""
db_uploader.py — CLI-утиліта для одноразового завантаження CSV-логів у таблицю БД.

Раніше: пряме підключення через psycopg2 з реальним паролем, захардкодженим
у коді (небезпечно — ніколи так не робіть), і з помилкою, через яку виняток
підключення маскувався UnboundLocalError у блоці finally.

Тепер: конфігурація (host/user/пароль/СКБД) береться виключно з .env через
config.py, а сам запис виконується через data_source.py, який працює як з
PostgreSQL, так і з MySQL.

Запуск:
  python db_uploader.py --csv database_audit_logs.csv --table raw_logs
"""
import argparse

import pandas as pd

import config
from data_source import write_raw_logs


def upload_logs(csv_path: str, table: str):
    df = pd.read_csv(csv_path)
    n = write_raw_logs(df, table=table)
    print(f"✅ Успішно завантажено {n} записів у таблицю '{table}'!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Завантаження CSV логів у БД")
    parser.add_argument("--csv", default="database_audit_logs.csv", help="Шлях до CSV-файлу")
    parser.add_argument("--table", default=None,
                         help="Назва таблиці (за замовчуванням — DB_LOGS_TABLE з .env)")
    args = parser.parse_args()

    try:
        upload_logs(args.csv, args.table or config.DB_LOGS_TABLE)
    except Exception as e:
        print(f"❌ Помилка: {e}")
