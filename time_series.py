"""
time_series.py — Часовий аналіз навантаження на БД (Hour-of-Week Z-Score).

Незалежний від main.py метод виявлення аномалій: замість оцінки окремих
запитів, аналізує АГРЕГОВАНЕ навантаження (запитів/год) у часі й порівнює
його із сезонним базлайном (за годиною тижня), щоб ловити точкові,
колективні та контекстні аномалії у трафіку.

Наразі працює на синтетичних даних для демонстрації методу (розділ диплому
"Аналіз часових рядів"). Якщо потрібно застосувати це до реального
навантаження з БД — замініть блок генерації даних (розділ 1) на
`load_audit_logs()` з data_source.py, згрупований по годинах
(`df.set_index('timestamp').resample('h').size()`), і викличте решту логіки
як є.

Запуск:
  python time_series.py
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

# ──────────────────────────────────────────────────────────────────
# 1. ГЕНЕРАЦІЯ ДАНИХ (4 тижні; перші 3 — базлайн, 4-й — тест)
# ──────────────────────────────────────────────────────────────────
np.random.seed(42)
WEEKS = 4
time_idx = pd.date_range(start='2026-04-13', periods=24 * 7 * WEEKS, freq='h')

def load_profile(ts):
    hour, is_weekend = ts.hour, ts.dayofweek >= 5
    if 9 <= hour <= 17:
        base = 80 + 30 * np.sin(np.pi * (hour - 9) / 8)
    elif 18 <= hour <= 22:
        base = 40 - 3 * (hour - 18)
    else:
        base = 10
    if is_weekend:
        base *= 0.35
    return max(0, base + np.random.normal(0, 5))

df = pd.DataFrame({'Query_Count': [load_profile(t) for t in time_idx]}, index=time_idx)
df['hour_of_week'] = df.index.dayofweek * 24 + df.index.hour

# ──────────────────────────────────────────────────────────────────
# 2. БАЗЛАЙН (перші 3 тижні)
#    MIN_STD: мінімальне std = 15% від середнього, але не менше 5 запитів.
#    Це запобігає хибним спрацюванням через низький нічний шум.
# ──────────────────────────────────────────────────────────────────
history = df[df.index < '2026-05-04']
baseline = history.groupby('hour_of_week')['Query_Count'].agg(
    Baseline_Mean='mean', Baseline_Std='std').reset_index()

baseline['Min_Std'] = np.maximum(baseline['Baseline_Mean'] * 0.15, 5)
baseline['Baseline_Std'] = np.maximum(baseline['Baseline_Std'], baseline['Min_Std'])

df = df.merge(baseline[['hour_of_week', 'Baseline_Mean', 'Baseline_Std']],
              on='hour_of_week', how='left')
df.index = time_idx

# ──────────────────────────────────────────────────────────────────
# 3. АНОМАЛІЇ (лише 4-й тиждень)
# ──────────────────────────────────────────────────────────────────
# ① Точкова: масовий злив даних у вівторок о 03:00
df.loc['2026-05-05 03:00:00', 'Query_Count'] += 145

# ② Колективна: повільне сканування БД у середу вночі (01:00–04:00)
for h in ['2026-05-06 01:00', '2026-05-06 02:00',
          '2026-05-06 03:00', '2026-05-06 04:00']:
    df.loc[h, 'Query_Count'] += 68

# ③ Контекстна: пік навантаження у неділю вдень (нетипово для вихідного)
df.loc['2026-05-10 14:00:00', 'Query_Count'] += 110

# ──────────────────────────────────────────────────────────────────
# 4. ВИЯВЛЕННЯ (Z-Score)
# ──────────────────────────────────────────────────────────────────
THRESHOLD = 3.5
df['Z_Score']    = (df['Query_Count'] - df['Baseline_Mean']) / df['Baseline_Std']
df['Is_Anomaly'] = df['Z_Score'].abs() > THRESHOLD

week4     = df[df.index >= '2026-05-04'].copy()
anomalies = week4[week4['Is_Anomaly']]

# ──────────────────────────────────────────────────────────────────
# 5. ГРАФІК
# ──────────────────────────────────────────────────────────────────
fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(15, 9), sharex=True,
                                gridspec_kw={'height_ratios': [3, 1]})
BG = '#0f1923'
fig.patch.set_facecolor(BG)
for ax in (ax1, ax2):
    ax.set_facecolor(BG)
    ax.tick_params(colors='#8899aa')
    for sp in ax.spines.values(): sp.set_edgecolor('#2a3f55')

# Вихідні — фонова заливка
for d in range(7):
    day = pd.Timestamp('2026-05-04') + pd.Timedelta(days=d)
    if day.dayofweek >= 5:
        for ax in (ax1, ax2):
            ax.axvspan(day, day + pd.Timedelta(hours=24), alpha=0.08, color='#b39ddb')

# Верхній графік
ax1.fill_between(week4.index, week4['Query_Count'], alpha=0.18, color='#4a9eda')
ax1.plot(week4.index, week4['Query_Count'],
         label='SQL-запитів/год (факт)', color='#4a9eda', linewidth=1.4)
ax1.plot(week4.index, week4['Baseline_Mean'],
         label='Базлайн (норма по Hour-of-Week)', color='#f4a261',
         linestyle='--', linewidth=1.8)

upper = week4['Baseline_Mean'] + THRESHOLD * week4['Baseline_Std']
lower = (week4['Baseline_Mean'] - THRESHOLD * week4['Baseline_Std']).clip(lower=0)
ax1.fill_between(week4.index, lower, upper, alpha=0.13, color='#56c596',
                 label=f'Коридор норми (±{THRESHOLD}σ)')
ax1.scatter(anomalies.index, anomalies['Query_Count'],
            color='#ff4560', s=200, zorder=6, marker='*',
            label=f'Аномалія (|Z-Score| > {THRESHOLD})')

# Підписи трьох ключових аномалій
key_anomalies = {
    pd.Timestamp('2026-05-05 03:00'): '① Точкова\nаномалія',
    pd.Timestamp('2026-05-06 02:00'): '② Колективна\nаномалія',
    pd.Timestamp('2026-05-10 14:00'): '③ Контекстна\nаномалія',
}
for ts, lbl in key_anomalies.items():
    if ts in week4.index and week4.loc[ts, 'Is_Anomaly']:
        ax1.annotate(lbl, xy=(ts, week4.loc[ts, 'Query_Count']),
                     xytext=(0, 26), textcoords='offset points',
                     ha='center', fontsize=8.5, color='#ff4560',
                     arrowprops=dict(arrowstyle='->', color='#ff4560', lw=1.3))

ax1.set_title('Аналіз часових рядів: Виявлення сезонних відхилень у логах БД\n'
              'Метод: Hour-of-Week Z-Score | Базлайн: 3 тижні | Поріг: 3.5σ',
              fontsize=13, color='white', pad=12)
ax1.set_ylabel('SQL-запитів/год', color='#8899aa', fontsize=11)
ax1.legend(loc='upper left', fontsize=9, facecolor='#1a2a3a',
           labelcolor='white', edgecolor='#2a3f55')
ax1.grid(True, alpha=0.15, color='#4a9eda')

# Нижній графік — Z-Score
ax2.plot(week4.index, week4['Z_Score'], color='#56c596', linewidth=1.2, label='Z-Score')
ax2.axhline(THRESHOLD,  color='#ff4560', ls='--', lw=1.3, label=f'Поріг ±{THRESHOLD}σ')
ax2.axhline(-THRESHOLD, color='#ff4560', ls='--', lw=1.3)
ax2.axhline(0, color='#8899aa', lw=0.6)
ax2.fill_between(week4.index, week4['Z_Score'], 0,
                 where=week4['Z_Score'].abs() > THRESHOLD,
                 color='#ff4560', alpha=0.45, label='Зона аномалії')
ax2.set_ylabel('Z-Score', color='#8899aa', fontsize=11)
ax2.set_xlabel('Дата та час', color='#8899aa', fontsize=11)
ax2.legend(loc='upper left', fontsize=8, facecolor='#1a2a3a',
           labelcolor='white', edgecolor='#2a3f55')
ax2.grid(True, alpha=0.15, color='#4a9eda')
ax2.set_ylim(-6, 14)

ax2.xaxis.set_major_formatter(mdates.DateFormatter('%a\n%d.%m'))
ax2.xaxis.set_major_locator(mdates.HourLocator(interval=12))
plt.setp(ax2.xaxis.get_majorticklabels(), color='#8899aa', fontsize=8)

plt.tight_layout(h_pad=0.5)
# Раніше: абсолютний шлях специфічний для пісочниці Claude
# (/mnt/user-data/outputs/...), який не існує на звичайній машині.
# Тепер: відносний шлях поруч зі скриптом.
plt.savefig('time_series_analysis.png', dpi=180, bbox_inches='tight', facecolor=BG)
plt.close()
print("✅ Графік збережено у 'time_series_analysis.png'.")

# ──────────────────────────────────────────────────────────────────
# 6. ЗВІТ
# ──────────────────────────────────────────────────────────────────
days_ua = ['Пн','Вт','Ср','Чт','Пт','Сб','Нд']
print(f"\n{'─'*72}")
print(f"{'Час':<22} {'Запитів/год':>12} {'Базлайн':>9} {'Z-Score':>9}  День  Тип")
print('─'*72)
for ts, row in anomalies.iterrows():
    if ts in key_anomalies:
        atype = key_anomalies[ts].replace('\n', ' ')
    else:
        atype = 'колективна' if pd.Timestamp('2026-05-06 01:00') <= ts <= pd.Timestamp('2026-05-06 04:00') else '—'
    print(f"{str(ts):<22} {row['Query_Count']:>12.1f} "
          f"{row['Baseline_Mean']:>9.1f} {row['Z_Score']:>9.2f}  "
          f"{days_ua[ts.dayofweek]}    {atype}")
print(f"\nВсього: {len(anomalies)} | Метод: Hour-of-Week Z-Score | Поріг: ±{THRESHOLD}σ")
