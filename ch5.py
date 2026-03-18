#!/usr/bin/python3

################
# 
# pip install requests routeros-api
################

import requests
import ipaddress
from routeros_api import RouterOsApiPool

# Конфигурация
# адреса для получения списков  сетей
SOURCES = [
    "http://localhost/cidr.txt",
    "https://www.cloudflare.com/ips-v4/",
    "https://core.telegram.org/resources/cidr.txt"
]
# Настройки подключения
CONFIG_CONNECT = {
        'username': 'user',   # имя пользователя
        'password': 'passwd',               # пароль пользователя
        'port': 8729,                           # порт для подключения 8729 для ssl (без ssl 8728 - не использовать)
        'use_ssl': True,                        # использовать  ssl
        'ssl_verify': False                     # не проверять сертификат
}

# Список MikroTik-устройств для обработки
MIKROTIK_DEVICES = [
    {
        'host': '192.168.1.1',
        'name': 'router'  # Имя для логирования
    }
]

FIREWALL_LIST_NAME = 'LIST-NAME'              # имя  адрес листа
SCRIPT_TAG = 'managed_by_script'                # комментарий к записи, скрипт управляет только записями с этим комментарием

def is_ipv4_address(address):
    """Проверяет, является ли адрес IPv4 (включая CIDR), с улучшенной обработкой ошибок."""
    try:
        # Убираем пробелы и комментарии
        address = address.strip()
        if not address or address.startswith('#'):
            return False

        # Проверяем, что это не IPv6 (простой эвристический чек)
        if ':' in address:
            return False

        # Создаём объект сети — работает и для одиночных IP, и для CIDR
        network = ipaddress.ip_network(address, strict=False)
        # Проверяем, что это IPv4, а не IPv6
        return isinstance(network, ipaddress.IPv4Network)
    except ValueError:
        return False
    except Exception:
        return False  # Любые другие исключения тоже считаем ошибкой

def normalize_address(address):
    """Нормализует адрес: убирает лишние пробелы, приводит к стандартному виду."""
    address = address.strip()
    # Для одиночных IPv4 без маски добавляем /32
    if '/' not in address and is_ipv4_address(address):
        address += '/32'
    return address

def download_addresses(sources):
    """Скачивает и нормализует IP‑адреса/CIDR из списка источников, фильтрует IPv6."""
    all_addresses = set()
    for url in sources:
        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            lines = response.text.splitlines()
            for line in lines:
                line = line.strip()
                if line and not line.startswith('#'):
                    # Фильтруем IPv6 на этапе загрузки
                    if is_ipv4_address(line):
                        normalized = normalize_address(line)
                        all_addresses.add(normalized)
                    else:
                        print(f"Пропущен некорректный или IPv6 адрес: {line}")
        except requests.RequestException as e:
            print(f"Ошибка загрузки из {url}: {e}")
    return all_addresses

def connect_to_mikrotik(device, config):
    """Устанавливает соединение с MikroTik."""
    try:
        connection = RouterOsApiPool(
            device['host'],
            username=config['username'],
            password=config['password'],
            port=config['port'],
            plaintext_login=True,
            use_ssl=config['use_ssl'],
            ssl_verify=config['ssl_verify']
        )
        return connection.get_api()
    except Exception as e:
        print(f"Ошибка подключения к {device['name']} ({device['host']}): {e}")
        return None

def get_firewall_entries(api, list_name):
    """Получает все записи из списка фаервола с их ID и комментарием."""
    firewall_api = api.get_resource('/ip/firewall/address-list')
    entries = firewall_api.get(list=list_name)
    result = {}
    for entry in entries:
        address = normalize_address(entry.get('address', ''))
        entry_id = entry.get('id', '')
        comment = entry.get('comment', '')
        result[address] = {
            'id': entry_id,
            'comment': comment
        }
    return result

def sync_firewall(api, target_addresses, list_name, script_tag, device_name):
    """Синхронизирует фаервол с целевыми адресами, избегая дубликатов."""
    firewall_api = api.get_resource('/ip/firewall/address-list')

    # Получаем текущие записи фаервола
    current_entries = get_firewall_entries(api, list_name)

    # Определяем, что нужно добавить и удалить
    current_addresses = set(current_entries.keys())
    to_add = target_addresses - current_addresses
    to_remove = current_addresses - target_addresses

    print(f"\n--- Обработка устройства: {device_name} ---")

    # Удаляем устаревшие адреса, управляемые скриптом
    for addr in to_remove:
        entry = current_entries[addr]
        if script_tag in entry['comment']:
            try:
                firewall_api.remove(id=entry['id'])
                print(f"  Удален адрес: {addr}")
            except Exception as e:
                print(f"  Ошибка удаления адреса {addr}: {e}")

    # Добавляем недостающие адреса
    for addr in to_add:
        try:
            firewall_api.add(
                list=list_name,
                address=addr,
                comment=script_tag
            )
            print(f"  Добавлен адрес: {addr}")
        except Exception as e:
            if "already have such entry" in str(e):
                print(f"  Пропуск дубликата: {addr} (уже существует)")
            else:
                print(f"  Ошибка добавления адреса {addr}: {e}")

def main():
    print("Начинаем синхронизацию фаервола...")

    # Шаг 1: Скачиваем адреса
    print("Скачиваем IP‑адреса/CIDR...")
    target_addresses = download_addresses(SOURCES)
    print(f"Получено {len(target_addresses)} адресов для синхронизации.")

    # Шаг 2: Обрабатываем каждое устройство из списка
    for device in MIKROTIK_DEVICES:
        print(f"\nОбрабатываем устройство: {device['name']} ({device['host']})")
        api = connect_to_mikrotik(device, CONFIG_CONNECT)
        if not api:
            print(f"Не удалось подключиться к {device['name']}. Пропускаем.")
            continue

        # Шаг 3: Синхронизируем фаервол для текущего устройства
        sync_firewall(api, target_addresses, FIREWALL_LIST_NAME, SCRIPT_TAG, device['name'])

    print("\nСинхронизация завершена для всех устройств.")

if __name__ == "__main__":
    main()
