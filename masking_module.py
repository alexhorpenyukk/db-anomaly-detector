import re

# Валідний IPv4-октет: 0-255 (а не будь-які 1-3 цифри — старий regex
# помилково збігався і з "999.999.999.999", і з версіями бібліотек типу "1.2.3.4").
_OCTET = r'(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
_IPV4_RE = re.compile(rf'\b(?:{_OCTET}\.){{3}}{_OCTET}\b')


class DataMasker:
    """Маскує чутливі дані (IP-адреси, імена користувачів) у сирих логах
    перед тим, як вони підуть до зовнішнього LLM — вимога GDPR.

    Примітка щодо архітектури: мапінг real→masked існує лише в пам'яті
    цього об'єкта і скидається щоразу, коли створюється новий DataMasker
    (тобто на кожен запуск main.py). Це означає, що той самий користувач
    отримає РІЗНИЙ токен у різних звітах — прийнятно для одноразового
    аналізу, але заважає співставляти одного й того ж актора між кількома
    інцидентами. Якщо потрібна наскрізна кореляція між запусками, мапінг
    потрібно зберігати окремо (напр. у зашифрованому локальному сховищі),
    доступному лише авторизованим розслідувачам.
    """

    def __init__(self):
        self.ip_mapping = {}
        self.user_mapping = {}
        self.ip_counter = 1
        self.user_counter = 1

    def mask_ip(self, match):
        ip = match.group(0)
        if ip not in self.ip_mapping:
            self.ip_mapping[ip] = f"[IP_MASK_{self.ip_counter:03d}]"
            self.ip_counter += 1
        return self.ip_mapping[ip]

    def mask_user(self, match):
        user = match.group(1)
        if user not in self.user_mapping:
            self.user_mapping[user] = f"[USER_{self.user_counter:03d}]"
            self.user_counter += 1
        return f"user={self.user_mapping[user]}"

    def process_log(self, log_line: str) -> str:
        """Приймає сирий лог і повертає замаскований."""
        masked_line = _IPV4_RE.sub(self.mask_ip, log_line)
        masked_line = re.sub(r'user=([a-zA-Z0-9_]+)', self.mask_user, masked_line)
        return masked_line


# === БЛОК ТЕСТУВАННЯ ===
if __name__ == "__main__":
    masker = DataMasker()

    raw_logs = [
        "2024-05-20 10:15:00, user=admin_vlad, ip=192.168.1.10, query=SELECT * FROM employees;",
        "2024-05-20 10:16:00, user=admin_vlad, ip=192.168.1.10, query=UPDATE employees SET salary=5000;",
        "2024-05-20 11:00:00, user=dev_anna, ip=10.0.0.5, query=SELECT id FROM logs;",
        "2024-05-20 11:05:00, user=admin_vlad, ip=172.16.0.1, query=DROP TABLE finance_records;",
        "2024-05-20 11:06:00, user=dev_anna, note=version 1.999.999.999 is not an IP",
    ]

    print("--- СИРІ ЛОГИ ---")
    for log in raw_logs:
        print(log)

    print("\n--- ЗАМАСКОВАНІ ЛОГИ (Для відправки в LLM) ---")
    for log in raw_logs:
        print(masker.process_log(log))

    print("\n--- ТАБЛИЦЯ ВІДПОВІДНОСТЕЙ (Зберігається локально) ---")
    print("IPs:", masker.ip_mapping)
    print("Users:", masker.user_mapping)
