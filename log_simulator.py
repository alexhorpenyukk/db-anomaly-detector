import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

# Налаштування симуляції
NUM_LOGS = 10000
START_DATE = datetime(2026, 5, 1)

# Довідники сутностей (нормальна поведінка)
USERS = {
    'app_backend': {'weight': 0.7, 'ips': ['10.0.0.10', '10.0.0.11']},
    'analytics_bot': {'weight': 0.2, 'ips': ['10.0.0.50']},
    'dev_anna': {'weight': 0.08, 'ips': ['192.168.1.105']},
    'admin_vlad': {'weight': 0.02, 'ips': ['192.168.1.100']}
}

TABLES = ['users', 'transactions', 'employees', 'system_logs']
QUERY_TYPES = ['SELECT', 'INSERT', 'UPDATE', 'DELETE']

def generate_normal_log(timestamp):
    """Генерує одну легітимну транзакцію до БД"""
    user = random.choices(list(USERS.keys()), weights=[u['weight'] for u in USERS.values()])[0]
    ip = random.choice(USERS[user]['ips'])
    table = random.choice(TABLES)
    
    # Логіка нормальних запитів
    if user == 'app_backend':
        q_type = random.choices(['SELECT', 'INSERT', 'UPDATE'], weights=[0.6, 0.3, 0.1])[0]
        rows = random.randint(1, 10)
        duration = random.randint(2, 50)  # Швидкі запити
    elif user == 'analytics_bot':
        q_type = 'SELECT'
        rows = random.randint(1000, 50000)
        duration = random.randint(500, 5000) # Важкі аналітичні запити
    else:
        q_type = random.choice(QUERY_TYPES)
        rows = random.randint(1, 100)
        duration = random.randint(10, 200)

    # Базова імітація ресурсів (CPU та Memory залежать від кількості рядків та тривалості)
    base_cpu = min(99.0, (duration / 5000) * 100 + random.uniform(0.5, 5.0))
    base_memory = min(4000.0, (rows / 50000) * 2000 + random.uniform(10, 50))
    
    return [timestamp, user, ip, q_type, table, rows, duration, round(base_cpu, 2), round(base_memory, 2), 0]

# 1. ГЕНЕРАЦІЯ БАЗОВОГО ПОТОКУ (Норма)
print("⏳ Генеруємо нормальний потік логів...")
logs = []
current_time = START_DATE

for _ in range(NUM_LOGS):
    # Вдень запитів більше, вночі менше
    if 9 <= current_time.hour <= 18:
        current_time += timedelta(seconds=random.randint(1, 15))
    else:
        current_time += timedelta(seconds=random.randint(30, 300))
        
    logs.append(generate_normal_log(current_time))

df = pd.DataFrame(logs, columns=[
    'timestamp', 'user', 'ip', 'query_type', 'table', 
    'rows_returned', 'duration_ms', 'cpu_usage_percent', 'memory_usage_mb', 'is_anomaly'
])

# 2. ІН'ЄКЦІЯ АНОМАЛІЙ (Для тестування в Розділі 3)
print("🦠 Проводимо ін'єкцію кіберзагроз...")

# Аномалія 1 (Для пункту 3.2): Декартовий добуток (Cross Join) - витік пам'яті/CPU
# Нормальний користувач, звичайний SELECT, але ресурси зашкалюють
anomaly_1_idx = random.sample(range(len(df)), 15)
for idx in anomaly_1_idx:
    df.at[idx, 'cpu_usage_percent'] = random.uniform(95.0, 100.0)
    df.at[idx, 'memory_usage_mb'] = random.uniform(8000.0, 16000.0) # 8-16 GB RAM!
    df.at[idx, 'duration_ms'] = random.randint(15000, 60000)
    df.at[idx, 'is_anomaly'] = 1

# Аномалія 2 (Для пункту 3.3 - Isolation Forest): Викрадення акаунта
# Зломисник отримав доступ до 'dev_anna' з невідомого IP і робить DROP посеред ночі
df.loc[NUM_LOGS] = [
    datetime(2026, 5, 10, 3, 15, 0), 'dev_anna', '185.15.56.22', 'DELETE', 'users', 
    5000, 450, 15.2, 120.5, 1
]

# Аномалія 3 (Для пункту 3.4 - LLM): Масове вивантаження даних (Data Exfiltration)
# app_backend раптом починає повертати по 10 мільйонів рядків
anomaly_3_idx = random.sample(range(len(df)), 5)
for idx in anomaly_3_idx:
    df.at[idx, 'user'] = 'app_backend'
    df.at[idx, 'query_type'] = 'SELECT'
    df.at[idx, 'rows_returned'] = random.randint(5_000_000, 10_000_000)
    df.at[idx, 'is_anomaly'] = 1

# Сортуємо по часу після додавання аномалій
df = df.sort_values(by='timestamp').reset_index(drop=True)

# 3. ЗБЕРЕЖЕННЯ РЕЗУЛЬТАТУ
output_file = 'database_audit_logs.csv'
df.to_csv(output_file, index=False)
print(f"✅ Датасет успішно згенеровано та збережено у файл '{output_file}'!")
print(f"📊 Загалом записів: {len(df)}. З них аномалій: {df['is_anomaly'].sum()}")