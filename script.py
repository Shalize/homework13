import os
import requests
import json

# Предварительно получить api ключ, зарегистрировавшись на сайте virustotal
# Добавить ключ в переменные среды для пользователя в Свойствах системы, чтобы он не улетел во внешний мир

# Берем ключ к апи из переменной окружения
API_KEY = os.getenv("VT_API_KEY")

# Берем хэш файла
FILE_HASH = "44d88612fea8a8f36de82e1278abb02f"

if not API_KEY:
    raise ValueError("API ключ не найден! Задайте переменную окружения VT_API_KEY.")


# Обарщаемся к Viruatotal
url = f"https://www.virustotal.com/api/v3/files/{FILE_HASH}"

headers = {
    "x-apikey": API_KEY
}

response = requests.get(url, headers=headers)

if response.status_code == 200:
    data = response.json()
    print("Запрос выполнен успешно.")
else:
    print(f"Ошибка: {response.status_code}")
    print(response.text)

# Вывод результатов сканирования
print(json.dumps(data, indent=4))

stats = data["data"]["attributes"]["last_analysis_stats"]

print("Статистика сканирования файла:")
print(f"Вредоносных детектов: {stats['malicious']}")
print(f"Подозрительных: {stats['suspicious']}")
print(f"Безопасных: {stats['harmless']}")
print(f"Неопределенных: {stats['undetected']}")