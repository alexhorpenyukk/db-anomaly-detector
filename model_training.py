"""
model_training.py — Навчання та інференс ML-моделей (Isolation Forest + Autoencoder).

Розділяє два режими, необхідні для роботи проти "живої" бази даних:

  • train_and_save(df)  — навчає моделі на повному (історичному) наборі даних
                           і зберігає артефакти (моделі, scaler, частотні мапи
                           категоріальних ознак) на диск.

  • score(df)            — завантажує збережені артефакти й застосовує їх до
                           НОВОГО набору даних (наприклад, останньої партії
                           записів з БД), не перенавчаючи моделі щоразу.

Чому це важливо: у первісній версії частотне кодування (value_counts)
перераховувалось окремо при кожному запуску, з тих самих даних, що
подавались на інференс. Це працює для одноразового пакетного аналізу
цілого CSV, але ламається, якщо детектор регулярно опитує базу даних
невеликими партіями — частоти, пораховані по 5-10 нових рядках, не
мають нічого спільного з тими, на яких навчалась модель. Тому мапи
частот зберігаються разом з моделлю під час навчання і лише
застосовуються (без перерахунку) під час інференсу.
"""
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.neural_network import MLPRegressor

import config

FEATURES = ['user', 'ip', 'query_type', 'table',
            'rows_returned', 'duration_ms',
            'cpu_usage_percent', 'memory_usage_mb']
CATEGORICAL = ['user', 'ip', 'query_type', 'table']

ARTIFACT_PATH = config.MODEL_DIR / "anomaly_models.joblib"


def _encode(df: pd.DataFrame, freq_maps: dict) -> pd.DataFrame:
    """Застосовує вже обчислені (під час навчання) частотні мапи до
    категоріальних стовпців. Значення, яких не було під час навчання
    (новий користувач/IP), отримують частоту 0 — тобто трактуються як
    максимально нетипові, що є свідомим і безпечним рішенням."""
    X = df[FEATURES].copy()
    for col in CATEGORICAL:
        X[col] = X[col].map(freq_maps[col]).fillna(0.0)
    return X


def train_and_save(df: pd.DataFrame, contamination: float = 0.005) -> dict:
    """Навчає Isolation Forest + Autoencoder на df і зберігає всі артефакти
    (моделі, scaler, частотні мапи, поріг MSE) у config.MODEL_DIR."""
    freq_maps = {col: df[col].value_counts(normalize=True).to_dict() for col in CATEGORICAL}
    X = _encode(df, freq_maps)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    has_labels = 'is_anomaly' in df.columns
    y_true = df['is_anomaly'].values if has_labels else np.zeros(len(df))
    X_normal = X_scaled[y_true == 0] if has_labels else X_scaled

    iso = IsolationForest(n_estimators=200, contamination=contamination,
                           random_state=42, n_jobs=-1)
    iso.fit(X_scaled)

    ae = MLPRegressor(hidden_layer_sizes=(6, 3, 6), activation='relu',
                       solver='adam', max_iter=300, random_state=42)
    ae.fit(X_normal, X_normal)
    mse_normal = np.mean(np.power(X_normal - ae.predict(X_normal), 2), axis=1)
    threshold = float(np.percentile(mse_normal, 99.5))

    artifacts = {
        "scaler": scaler,
        "iso_forest": iso,
        "autoencoder": ae,
        "threshold": threshold,
        "freq_maps": freq_maps,
        "features": FEATURES,
    }
    joblib.dump(artifacts, ARTIFACT_PATH)
    print(f"✅ Моделі навчено та збережено у {ARTIFACT_PATH}")
    return artifacts


def load_artifacts() -> dict:
    if not ARTIFACT_PATH.exists():
        raise FileNotFoundError(
            f"Не знайдено збережених моделей у {ARTIFACT_PATH}.\n"
            f"Спочатку запустіть навчання: python main.py --train"
        )
    return joblib.load(ARTIFACT_PATH)


def score(df: pd.DataFrame, artifacts: dict = None):
    """Застосовує збережені (або щойно навчені) моделі до df.
    Повертає (if_pred, ae_pred) — масиви 0/1."""
    artifacts = artifacts or load_artifacts()
    X = _encode(df, artifacts["freq_maps"])
    X_scaled = artifacts["scaler"].transform(X)

    if_pred = (artifacts["iso_forest"].predict(X_scaled) == -1).astype(int)

    mse = np.mean(np.power(X_scaled - artifacts["autoencoder"].predict(X_scaled), 2), axis=1)
    ae_pred = (mse > artifacts["threshold"]).astype(int)

    return if_pred, ae_pred
