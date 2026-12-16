"""
ml_models.py — Окремий скрипт для навчання/оцінки ML-моделей з візуалізацією
та метриками (classification_report, confusion matrix) проти РОЗМІЧЕНИХ даних
(потрібен стовпець is_anomaly).

Це НЕ частина продуктивного пайплайну (main.py) — та використовує
model_training.py, де частотні мапи та scaler зберігаються як артефакти,
щоб інференс на нових даних був консистентним з навчанням.

Цей файл — інструмент для розділу диплому "Оцінка ефективності моделей":
показує якість моделей на тестовому наборі з відомими мітками. Використовуйте
model_training.py + main.py для реальної роботи (в т.ч. без міток).

Запуск:
  python ml_models.py
"""
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import classification_report, confusion_matrix

import config
from data_source import load_audit_logs
from model_training import train_and_save

# ──────────────────────────────────────────────────────────────────
# 1. ЗАВАНТАЖЕННЯ ДАНИХ (те саме джерело, що й production-пайплайн)
# ──────────────────────────────────────────────────────────────────
print("⏳ Завантаження даних та підготовка...")
df = load_audit_logs()

if 'is_anomaly' not in df.columns:
    raise SystemExit(
        "ml_models.py потребує розмічений набір даних (стовпець 'is_anomaly') "
        "для обчислення метрик якості. Для роботи без міток використовуйте main.py."
    )

y_true = df['is_anomaly'].values

# ──────────────────────────────────────────────────────────────────
# 2. НАВЧАННЯ (Isolation Forest + Autoencoder) через спільний модуль
# ──────────────────────────────────────────────────────────────────
print("🌲🧠 Навчання моделей (Isolation Forest + Autoencoder)...")
artifacts = train_and_save(df)

from model_training import score as _score  # локальний імпорт, щоб уникнути циклів
if_pred, ae_pred = _score(df, artifacts)

df['if_anomaly'] = if_pred
df['ae_anomaly'] = ae_pred

# Для графіка помилки відтворення нам знадобиться "сирий" MSE, а не лише 0/1:
X = df[artifacts["features"]].copy()
for col in ['user', 'ip', 'query_type', 'table']:
    X[col] = X[col].map(artifacts["freq_maps"][col]).fillna(0.0)
X_scaled = artifacts["scaler"].transform(X)
mse = np.mean(np.power(X_scaled - artifacts["autoencoder"].predict(X_scaled), 2), axis=1)
threshold = artifacts["threshold"]

# ──────────────────────────────────────────────────────────────────
# 3. ЗВІТ У КОНСОЛЬ
# ──────────────────────────────────────────────────────────────────
print("\n" + "═" * 55)
print("  РЕЗУЛЬТАТИ: ISOLATION FOREST")
print("═" * 55)
print(classification_report(y_true, df['if_anomaly'],
                             target_names=['Норма', 'Аномалія'], digits=3))

print("═" * 55)
print("  РЕЗУЛЬТАТИ: AUTOENCODER")
print("═" * 55)
print(classification_report(y_true, df['ae_anomaly'],
                             target_names=['Норма', 'Аномалія'], digits=3))

# ──────────────────────────────────────────────────────────────────
# 4. ВІЗУАЛІЗАЦІЯ — 3 графіки
# ──────────────────────────────────────────────────────────────────
BG, BLUE, RED, ORG = '#0f1923', '#4a9eda', '#ff4560', '#f4a261'

fig = plt.figure(figsize=(16, 13))
fig.patch.set_facecolor(BG)
gs = fig.add_gridspec(2, 2, hspace=0.42, wspace=0.32)
ax_re = fig.add_subplot(gs[0, :])
ax_cm1 = fig.add_subplot(gs[1, 0])
ax_cm2 = fig.add_subplot(gs[1, 1])


def style(ax):
    ax.set_facecolor(BG)
    ax.tick_params(colors='#8899aa')
    for sp in ax.spines.values():
        sp.set_edgecolor('#2a3f55')


style(ax_re)
ax_re.scatter(df.index[y_true == 0], mse[y_true == 0],
              alpha=0.4, s=8, label='Нормальні запити', color=BLUE)
ax_re.scatter(df.index[y_true == 1], mse[y_true == 1],
              alpha=0.95, s=60, label="Реальні аномалії (атаки)", color=RED, zorder=5)
ax_re.axhline(threshold, color=ORG, linestyle='--', linewidth=1.6,
              label=f'Поріг аномальності: {threshold:.3f} (99.5-й перцентиль норми)')
ax_re.set_title('Autoencoder — Помилка відтворення (Reconstruction Error, MSE)',
                 color='white', fontsize=12, pad=10)
ax_re.set_xlabel('Індекс транзакції (часовий порядок)', color='#8899aa', fontsize=10)
ax_re.set_ylabel('MSE (чим вище — тим підозріліше)', color='#8899aa', fontsize=10)
ax_re.legend(facecolor='#1a2a3a', labelcolor='white', fontsize=9)
ax_re.grid(True, alpha=0.1, color=BLUE)

models = [("Isolation Forest", df['if_anomaly']), ("Autoencoder", df['ae_anomaly'])]
for ax, (name, y_pred) in zip([ax_cm1, ax_cm2], models):
    cm = confusion_matrix(y_true, y_pred)
    cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)
    sns.heatmap(cm_norm, annot=cm, fmt='d', cmap='Blues', ax=ax,
                xticklabels=['Норма', 'Аномалія'], yticklabels=['Норма', 'Аномалія'],
                cbar=False, annot_kws={"size": 13, "color": "white"})
    ax.set_facecolor(BG)
    ax.set_title(f'Confusion Matrix — {name}', color='white', fontsize=11, pad=8)
    ax.set_xlabel('Передбачення (Predicted)', color='#8899aa', fontsize=9)
    ax.set_ylabel('Реальність (Actual)', color='#8899aa', fontsize=9)
    ax.tick_params(colors='#8899aa')
    labels_cm = [['TN', 'FP'], ['FN', 'TP']]
    for r in range(2):
        for c in range(2):
            ax.text(c + 0.5, r + 0.78, labels_cm[r][c],
                    ha='center', va='center', fontsize=8,
                    color='#f4a261', fontweight='bold')

fig.suptitle('ML-моделі виявлення аномалій у логах БД\nIsolation Forest vs Autoencoder',
             color='white', fontsize=14, y=0.98)

plt.savefig('ml_results.png', facecolor=BG, dpi=180, bbox_inches='tight')
print("\n✅ Графік збережено у 'ml_results.png'")
