"""
Лабораторна робота № 6. Модуль 1.
Інвентаризація мережевих ресурсів: маніпуляції словниками (dict),
безпечний доступ, оновлення та генерація інвертованих індексів.
Освітній компонент: Програмування на Python.
"""

import sys
import time


def create_initial_host_database() -> dict[str, dict]:
    """
    Створює первинний реєстр мережевих хостів корпоративного сегмента.
    Ключ: IP-адреса (str). Значення: словник параметрів хоста.
    """
    hosts_db = {
        "192.168.1.10": {
            "hostname": "srv-web-01",
            "os_type": "Linux Ubuntu 22.04",
            "open_ports": {80, 443, 22, 9100},
            "roles": ["web", "production"],
        },
        "192.168.1.15": {
            "hostname": "srv-db-01",
            "os_type": "Linux Debian 11",
            "open_ports": {5432, 22, 9100},
            "roles": ["database", "production"],
        },
        "192.168.1.20": {
            "hostname": "srv-app-dev",
            "os_type": "Linux Ubuntu 22.04",
            "open_ports": {8080, 22, 3306, 9100},
            "roles": ["application", "development"],
        },
        "192.168.1.25": {
            "hostname": "srv-win-dc",
            "os_type": "Windows Server 2022",
            "open_ports": {53, 88, 389, 445, 3389},
            "roles": ["domain_controller", "infrastructure"],
        },
    }
    return hosts_db


def add_or_update_host(hosts_db: dict, ip_address: str, host_info: dict) -> None:
    """
    Додає новий хост або оновлює параметри існуючого вузла
    за допомогою словникового методу update().
    """
    if ip_address in hosts_db:
        hosts_db[ip_address].update(host_info)
    else:
        hosts_db[ip_address] = host_info


def decommission_host(hosts_db: dict, ip_address: str) -> dict:
    """
    Вилучає виведений з експлуатації хост за допомогою методу pop(),
    запобігаючи виникненню винятку KeyError.
    """
    removed_host = hosts_db.pop(ip_address, None)
    if removed_host is None:
        print(f"Попередження: Спроба видалення неіснуючого хоста {ip_address}.")
    return removed_host


def build_inverted_port_index(hosts_db: dict) -> dict[int, list[str]]:
    """
    Будує інвертований індекс портів за допомогою Dict Comprehension:
    відображає кожен унікальний мережевий порт на список імен хостів (hostname).
    """
    # 1. Знаходження множини всіх унікальних портів мережі
    all_unique_ports = set()
    for host_data in hosts_db.values():
        all_unique_ports.update(host_data.get("open_ports", set()))

    # 2. Генерація інвертованого індексу Port -> [Hostnames]
    inverted_index = {
        port: [
            host["hostname"]
            for host in hosts_db.values()
            if port in host.get("open_ports", set())
        ]
        for port in sorted(all_unique_ports)
    }
    return inverted_index


def print_inventory_report(hosts_db: dict, inverted_index: dict) -> None:
    """Виводить на екран відформатований інженерний звіт інвентаризації."""
    header_sep = "=" * 80
    sub_sep = "-" * 80

    print(header_sep)
    print(f"{'РЕЄСТР МЕРЕЖЕВИХ АКТИВІВ ТА ПОРТОВОЇ ТОПОЛОГІЇ':^80}")
    print(header_sep)
    print(f"| {'IP-адреса':<15} | {'Hostname':<15} | {'Операційна система':<22} | {'Відкриті порти':<18} |")
    print(sub_sep)

    for ip, data in sorted(hosts_db.items()):
        ports_str = ", ".join(str(p) for p in sorted(data["open_ports"]))
        print(f"| {ip:<15} | {data['hostname']:<15} | {data['os_type']:<22} | {ports_str:<18} |")

    print(header_sep)
    print(f"{'ІНВЕРТОВАНИЙ ІНДЕКС: МЕРЕЖЕВИЙ ПОРТ -> СПИСОК ХОСТІВ':^80}")
    print(sub_sep)
    for port, host_list in inverted_index.items():
        hosts_str = ", ".join(host_list)
        print(f"  Порт {port:>5d} : {hosts_str}")
    print(header_sep + "\n")


def main() -> None:
    """Головна точка входу модуля інвентаризації мережевих ресурсів."""
    t_start = time.perf_counter()

    # 1. Створення бази
    network_db = create_initial_host_database()

    # 2. CRUD-модифікація: додавання шлюзу моніторингу
    new_monitoring_node = {
        "hostname": "srv-mon-01",
        "os_type": "Linux AlmaLinux 9",
        "open_ports": {22, 9090, 3000, 9100},
        "roles": ["monitoring", "infrastructure"],
    }
    add_or_update_host(network_db, "192.168.1.50", new_monitoring_node)

    # 3. Вилучення тестового вузла розробки
    decommission_host(network_db, "192.168.1.20")

    # 4. Побудова інвертованого індексу
    port_index = build_inverted_port_index(network_db)

    # 5. Виведення звіту
    print_inventory_report(network_db, port_index)

    t_elapsed = time.perf_counter() - t_start
    print(f"Час виконання модуля інвентаризації: {t_elapsed * 1000:.3f} мс\n")


if __name__ == "__main__":
    main()