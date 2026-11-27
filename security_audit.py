"""
Лабораторна робота № 6. Модуль 2.
Аудит безпеки мережевих портів, розрахунок коефіцієнта Жаккара
та частотний аналіз подій засобами collections.Counter.
Освітній компонент: Програмування на Python.
"""

from collections import Counter
import sys
import time


# Нормативний еталон обов'язкових відкритих портів безпечного веб-сервера (Baseline)
# Порти: 80 (HTTP), 443 (HTTPS), 22 (SSH Management), 9100 (Prometheus Node Exporter)
SECURITY_BASELINE_WEB: frozenset[int] = frozenset({80, 443, 22, 9100})


def audit_host_port_security(actual_ports: set[int], baseline_ports: frozenset[int]) -> dict:
    """
    Здійснює теоретико-множинний аудит відповідності конфігурації портів:
    обчислює несанкціоновані порти, відсутні обов'язкові порти та індекс Жаккара.
    """
    # 1. Пошук несанкціонованих відкритих портів (A \ B)
    unauthorized_ports = actual_ports.difference(baseline_ports)

    # 2. Пошук відсутніх обов'язкових служб (B \ A)
    missing_required_ports = baseline_ports.difference(actual_ports)

    # 3. Спільні легітимні порти (A ∩ B)
    compliant_ports = actual_ports.intersection(baseline_ports)

    # 4. Об'єднання всіх унікальних портів аудиту (A ∪ B)
    total_evaluated_ports = actual_ports.union(baseline_ports)

    # 5. Розрахунок коефіцієнта подібності Жаккара J(A, B) = |A ∩ B| / |A ∪ B|
    if not total_evaluated_ports:
        jaccard_index = 1.0
    else:
        jaccard_index = len(compliant_ports) / len(total_evaluated_ports)

    return {
        "compliant_ports": compliant_ports,
        "unauthorized_ports": unauthorized_ports,
        "missing_required_ports": missing_required_ports,
        "jaccard_similarity": jaccard_index,
    }


def analyze_security_event_frequency(event_stream: list[str]) -> Counter:
    """
    Здійснює частотний аналіз потоку інцидентів та спроб доступу
    за допомогою оптимізованої структури collections.Counter.
    """
    event_counter = Counter(event_stream)
    return event_counter


def main() -> None:
    """Головна точка входу модуля аудиту безпеки."""
    t_start = time.perf_counter()

    print("=" * 80)
    print(f"{'ТЕОРЕТИКО-МНОЖИННИЙ АУДИТ БЕЗПЕКИ ТА ЧАСТОТНИЙ АНАЛІЗ':^80}")
    print("=" * 80)

    # Стан реального сервера з аномальними відкритими портами 21 (FTP), 3306 (MySQL) та закритим 9100
    actual_server_ports = {80, 443, 22, 21, 3306}

    print(f"Нормативний профіль (Baseline): {sorted(SECURITY_BASELINE_WEB)}")
    print(f"Фактичний стан портів сервера:   {sorted(actual_server_ports)}")
    print("-" * 80)

    # 1. Теоретико-множинний аналіз
    audit_results = audit_host_port_security(actual_server_ports, SECURITY_BASELINE_WEB)

    print(f"{'РЕЗУЛЬТАТИ ВАЛІДАЦІЇ КОНФІГУРАЦІЇ ПОРТІВ':^80}")
    print(f"  Легітимні відкриті порти (A ∩ B):       {sorted(audit_results['compliant_ports'])}")
    print(f"  НЕБЕЗПЕЧНІ порти (A \\ B - Усунути!):  {sorted(audit_results['unauthorized_ports'])}")
    print(f"  ВІДСУТНІ служби (B \\ A - Запустити!): {sorted(audit_results['missing_required_ports'])}")
    print(
        f"  Коефіцієнт відповідності Жаккара:     "
        f"{audit_results['jaccard_similarity'] * 100:.2f}% (J = {audit_results['jaccard_similarity']:.4f})"
    )
    print("-" * 80)

    # 2. Частотний аналіз логів брандмауера
    firewall_blocked_ips = [
        "198.51.100.24", "203.0.113.5", "198.51.100.24", "192.0.2.1",
        "198.51.100.24", "203.0.113.5", "198.51.100.99", "198.51.100.24",
        "203.0.113.5", "192.0.2.1", "198.51.100.24", "198.51.100.24",
    ]

    freq_stats = analyze_security_event_frequency(firewall_blocked_ips)

    print(f"{'ЧАСТОТНИЙ АНАЛІЗ ЗАБЛОКОВАНИХ АДРЕС (TOP ATTACKERS)':^80}")
    print(f"| {'Ранг':^6} | {'Джерело атаки (IP)':^25} | {'Кількість блокувань':^20} | {'Частка від усіх':^17} |")
    print("-" * 80)

    total_events = len(firewall_blocked_ips)
    for rank, (ip, count) in enumerate(freq_stats.most_common(3), start=1):
        percentage = (count / total_events) * 100.0
        print(f"| {rank:^6d} | {ip:^25} | {count:^20d} | {percentage:^17.2f}% |")

    print("=" * 80 + "\n")
    t_elapsed = time.perf_counter() - t_start
    print(f"Час виконання модуля аудиту безпеки: {t_elapsed * 1000:.3f} мс\n")


if __name__ == "__main__":
    main()