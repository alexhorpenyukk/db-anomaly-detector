"""
main.py — Головний файл системи виявлення аномалій у логах БД

Pipeline:
  Крок 1 → Завантаження даних (CSV або будь-яка SQL БД — config.DATA_SOURCE)
  Крок 2 → ML-аналіз (Isolation Forest + Autoencoder): навчання (--train)
             АБО інференс збереженою моделлю (за замовчуванням)
  Крок 3 → Консенсус моделей
  Крок 4 → Маскування (GDPR) + LLM-аналіз через Gemini
  Крок 5 → Генерація HTML-звіту (+ опційний запис результатів назад у БД)

Приклади запуску:
  # Перше навчання на демонстраційному CSV
  python main.py --source csv --train

  # Подальший інференс на тому ж CSV збереженою моделлю
  python main.py --source csv

  # Підключення до "живої" бази (PostgreSQL або MySQL — див. .env)
  python main.py --source db --db-table raw_logs
  python main.py --source db --write-back   # + запис результатів назад у БД

Секрети (пароль БД, Gemini API-ключ) — лише у .env, ніколи у коді.
"""
import argparse
import re
import time

import numpy as np
import pandas as pd
from google import genai

import config
from data_source import load_audit_logs, write_anomaly_results
from masking_module import DataMasker
from model_training import train_and_save, score as score_with_models
from report_generator import generate_html_report


SYSTEM_PROMPT = """Ти — старший інженер з кібербезпеки (Senior SOC Analyst).
ML-система (Isolation Forest + Autoencoder) позначила лог як аномальний.
ВАЖЛИВО: user та IP замасковані токенами ([USER_001], [IP_MASK_001]) згідно GDPR.

Надай звіт у форматі (без зайвого тексту):
РІВЕНЬ ЗАГРОЗИ: <Низький | Середній | Високий | Критичний>
ТИП АТАКИ: <одна-дві фрази>
ПОЯСНЕННЯ: <2-3 речення чому підозріло>
ДІЇ: <2-3 рекомендації для адміністратора>"""


# ══════════════════════════════════════════════════════════════════
# КРОК 1 — ЗАВАНТАЖЕННЯ
# ══════════════════════════════════════════════════════════════════
def step1_load(args):
    print("─" * 62)
    print(f"📂 КРОК 1: Завантаження даних (джерело: {args.source})")
    print("─" * 62)

    df = load_audit_logs(source=args.source, csv_path=args.csv_path,
                          table=args.db_table, query=args.db_query)

    print(f"  Завантажено записів: {len(df):,}")
    if 'is_anomaly' in df.columns:
        print(f"  Розмічених аномалій (якщо є):   {df['is_anomaly'].sum()}")
    return df


# ══════════════════════════════════════════════════════════════════
# КРОК 2 — ML-АНАЛІЗ (навчання або інференс)
# ══════════════════════════════════════════════════════════════════
def step2_ml_analysis(df, args):
    print("\n" + "─" * 62)
    print("🌲 КРОК 2: ML-аналіз (Isolation Forest + Autoencoder)")
    print("─" * 62)

    if args.train:
        print("  Режим: НАВЧАННЯ (модель буде перезаписана)")
        artifacts = train_and_save(df)
    else:
        print("  Режим: ІНФЕРЕНС (використовується збережена модель)")
        artifacts = None  # score() завантажить з диска

    if_pred, ae_pred = score_with_models(df, artifacts)
    print(f"  Isolation Forest — підозрілих: {if_pred.sum()}")
    print(f"  Autoencoder      — підозрілих: {ae_pred.sum()}")
    return if_pred, ae_pred


# ══════════════════════════════════════════════════════════════════
# КРОК 3 — КОНСЕНСУС
# ══════════════════════════════════════════════════════════════════
def step3_consensus(df, if_pred, ae_pred, max_logs):
    print("\n" + "─" * 62)
    print("🔀 КРОК 3: Консенсус ML-моделей")
    print("─" * 62)

    df = df.copy()
    df['if_anomaly'] = if_pred
    df['ae_anomaly'] = ae_pred
    df['both_models'] = ((df['if_anomaly'] == 1) & (df['ae_anomaly'] == 1)).astype(int)
    df['ml_suspicious'] = ((df['if_anomaly'] == 1) | (df['ae_anomaly'] == 1)).astype(int)

    suspicious = (df[df['ml_suspicious'] == 1]
                  .sort_values('both_models', ascending=False)
                  .head(max_logs)
                  .reset_index(drop=True))

    print(f"  Isolation Forest:   {if_pred.sum():>4} підозрілих")
    print(f"  Autoencoder:        {ae_pred.sum():>4} підозрілих")
    print(f"  Консенсус (обидві): {df['both_models'].sum():>4} записів")
    print(f"  → Передаємо в LLM:  {len(suspicious):>4} записів")

    return suspicious


# ══════════════════════════════════════════════════════════════════
# КРОК 4 — МАСКУВАННЯ + LLM
# ══════════════════════════════════════════════════════════════════
def step4_mask_and_llm(suspicious_df):
    print("\n" + "─" * 62)
    print("🔒 КРОК 4: Маскування (GDPR) + LLM-аналіз Gemini")
    print("─" * 62)
    config.require_gemini_key()

    masker = DataMasker()
    client = genai.Client(api_key=config.GEMINI_API_KEY)
    results = []
    llm_reports = []

    for idx, row in suspicious_df.iterrows():
        raw_line = (
            f"timestamp={row['timestamp']}, user={row['user']}, "
            f"ip={row['ip']}, query_type={row['query_type']}, "
            f"table={row['table']}, rows_returned={row['rows_returned']}, "
            f"duration_ms={row['duration_ms']}ms, "
            f"cpu={row['cpu_usage_percent']:.1f}%, "
            f"memory={row['memory_usage_mb']:.0f}MB, "
            f"if_flag={row['if_anomaly']}, ae_flag={row['ae_anomaly']}"
        )
        masked_log = masker.process_log(raw_line)

        note = ("⚠️ Обидві ML-моделі — висока впевненість"
                if row['both_models'] else "Одна ML-модель")
        prompt = f"{SYSTEM_PROMPT}\n\nСтатус: {note}\nЛог: {masked_log}"

        print(f"\n  [{idx + 1}/{len(suspicious_df)}] {row['timestamp']} | "
              f"{row['query_type']} → {row['table']}")
        print(f"  Маскований лог: {masked_log}")
        print("  ⏳ Запит до Gemini...")

        try:
            response = client.models.generate_content(model=config.GEMINI_MODEL, contents=prompt)
            llm_report = response.text.strip()

            sev_m = re.search(r'РІВЕНЬ ЗАГРОЗИ:\s*(Низький|Середній|Високий|Критичний)', llm_report)
            atk_m = re.search(r'ТИП АТАКИ:\s*(.+)', llm_report)
            severity = sev_m.group(1) if sev_m else "—"
            attack_type = atk_m.group(1).strip() if atk_m else "—"

            print(f"\n  {'─' * 56}\n  📋 ЗВІТ #{idx + 1}:\n  {llm_report}\n  {'─' * 56}")

        except Exception as e:
            print(f"  ❌ Помилка: {e}")
            llm_report = ""
            severity = "ПОМИЛКА"
            attack_type = str(e)[:50]

        results.append({
            "№": idx + 1,
            "Час": row['timestamp'],
            "Запит": row['query_type'],
            "Таблиця": row['table'],
            "Рядків": int(row['rows_returned']),
            "Трив.(ms)": int(row['duration_ms']),
            "CPU%": f"{row['cpu_usage_percent']:.1f}",
            "IF": "✓" if row['if_anomaly'] else "–",
            "AE": "✓" if row['ae_anomaly'] else "–",
            "Загроза LLM": severity,
            "Тип атаки": attack_type,
        })
        llm_reports.append(llm_report)

        time.sleep(config.LLM_SLEEP_SEC)

    return results, llm_reports, masker


# ══════════════════════════════════════════════════════════════════
# КРОК 5 — ЗВІТ
# ══════════════════════════════════════════════════════════════════
def step5_report(results, llm_reports, masker, y_true, if_pred, ae_pred, args):
    print("\n" + "═" * 62)
    print("📊 КРОК 5: Зведений звіт")
    print("═" * 62)

    df_res = pd.DataFrame(results)
    print(df_res.to_string(index=False))

    print("\n📈 Розподіл загроз:")
    counts = df_res["Загроза LLM"].value_counts()
    for level in ["Критичний", "Високий", "Середній", "Низький", "ПОМИЛКА"]:
        if level in counts:
            print(f"  {level:<12} {'█' * counts[level]} ({counts[level]})")

    print(f"\n🔒 Таблиця маскування (не передавалась в LLM):")
    print(f"  Users: {masker.user_mapping}")
    print(f"  IPs:   {masker.ip_mapping}")

    print("\n" + "─" * 62)
    print("🌐 Генерація HTML-звіту...")
    generate_html_report(
        results=results,
        masker=masker,
        y_true=y_true,
        if_pred=if_pred,
        ae_pred=ae_pred,
        llm_reports=llm_reports,
        output_path=config.REPORT_PATH,
    )
    print(f"   Відкрий файл у браузері: {config.REPORT_PATH}")

    if args.write_back:
        print("\n💾 Запис результатів назад у БД...")
        n = write_anomaly_results(df_res)
        print(f"   ✅ {n} записів у таблиці {config.DB_RESULTS_TABLE}")

    print(f"\n✅ Pipeline завершено.")


# ══════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════
def parse_args():
    p = argparse.ArgumentParser(description="Детектор аномалій у логах БД")
    p.add_argument("--source", choices=["csv", "db"], default=config.DATA_SOURCE,
                    help="Джерело даних: csv або db (за замовч. з .env)")
    p.add_argument("--csv-path", default=None, help="Шлях до CSV (якщо --source csv)")
    p.add_argument("--db-table", default=None, help="Таблиця в БД (якщо --source db)")
    p.add_argument("--db-query", default=None,
                    help="Довільний SQL-запит замість читання цілої таблиці")
    p.add_argument("--train", action="store_true",
                    help="Перенавчити ML-моделі на цьому наборі даних і зберегти їх")
    p.add_argument("--write-back", action="store_true",
                    help="Записати результати LLM-аналізу назад у БД")
    p.add_argument("--max-logs", type=int, default=config.MAX_LLM_LOGS,
                    help="Максимум записів, що передаються в LLM за один запуск")
    return p.parse_args()


# ══════════════════════════════════════════════════════════════════
# ТОЧКА ВХОДУ
# ══════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("═" * 62)
    print("  СИСТЕМА ВИЯВЛЕННЯ АНОМАЛІЙ У ЛОГАХ БД")
    print("  Isolation Forest + Autoencoder + Gemini LLM")
    print("═" * 62)

    args = parse_args()

    df = step1_load(args)
    if_pred, ae_pred = step2_ml_analysis(df, args)
    suspicious = step3_consensus(df, if_pred, ae_pred, args.max_logs)
    results, llm_reports, masker = step4_mask_and_llm(suspicious)

    y_true = df['is_anomaly'].values if 'is_anomaly' in df.columns else np.zeros(len(df))
    step5_report(results, llm_reports, masker, y_true, if_pred, ae_pred, args)
