import pyshark
import matplotlib.pyplot as plt
from collections import Counter

print("=" * 50)
print("АНАЛИЗ СЕТЕВОГО ДАМПА")
print("=" * 50)

# ЭТАП 1. Загрузка данных
try:
    cap = pyshark.FileCapture('dhcp.pcapng')
    print(f"Файл загружен: dhcp.pcapng")
except Exception as e:
    print(f"Ошибка: {e}")
    exit()

# ЭТАП 2. Извлечение данных
dhcp_count = 0
dns_count = 0
dhcp_types = []
mac_addresses = []
domains = []

print("Обработка пакетов...")

for packet in cap:
    # DHCP
    if 'DHCP' in str(packet):
        dhcp_count += 1
        try:
            if hasattr(packet, 'dhcp'):
                # Тип DHCP
                if hasattr(packet.dhcp, 'option_dhcp_message_type'):
                    dhcp_types.append(packet.dhcp.option_dhcp_message_type)

                # MAC
                if hasattr(packet.dhcp, 'chaddr'):
                    mac_addresses.append(packet.dhcp.chaddr)
        except:
            pass

    # DNS
    if 'DNS' in str(packet):
        dns_count += 1
        try:
            if hasattr(packet, 'dns') and hasattr(packet.dns, 'qry_name'):
                domains.append(packet.dns.qry_name)
        except:
            pass

cap.close()

# ЭТАП 3. Вывод результатов
print("\n" + "=" * 50)
print("РЕЗУЛЬТАТЫ")
print("=" * 50)

print(f"\nВсего DHCP: {dhcp_count}")
print(f"Всего DNS: {dns_count}")

if dhcp_count > 0:
    print(f"\nТипы DHCP:")
    type_count = Counter(dhcp_types)
    for t, c in type_count.items():
        name = {'1': 'Discover', '2': 'Offer', '3': 'Request', '5': 'ACK'}.get(t, f'Тип {t}')
        print(f"  {name}: {c}")

    print(f"\nMAC-адреса:")
    for mac in set(mac_addresses):
        print(f"  {mac}")

if dns_count > 0:
    print(f"\nДомены:")
    for dom in set(domains):
        print(f"  {dom}")

# ЭТАП 4. Простой график
if dhcp_count > 0 or dns_count > 0:
    plt.figure(figsize=(8, 4))

    # Столбчатая диаграмма
    categories = ['DHCP', 'DNS']
    values = [dhcp_count, dns_count]

    plt.bar(categories, values, color=['blue', 'green'])
    plt.title('Соотношение протоколов')
    plt.ylabel('Количество пакетов')

    # Добавляем значения на столбцы
    for i, v in enumerate(values):
        plt.text(i, v + 0.1, str(v), ha='center')

    plt.show()

# ЭТАП 5. Сохранение
with open('analysis_result.txt', 'w') as f:
    f.write("РЕЗУЛЬТАТЫ АНАЛИЗА\n")
    f.write("=" * 30 + "\n")
    f.write(f"DHCP пакетов: {dhcp_count}\n")
    f.write(f"DNS пакетов: {dns_count}\n")

    if dhcp_count > 0:
        f.write(f"\nТипы DHCP:\n")
        for t, c in Counter(dhcp_types).items():
            f.write(f"  {t}: {c}\n")

        f.write(f"\nMAC-адреса:\n")
        for mac in set(mac_addresses):
            f.write(f"  {mac}\n")

print(f"\nРезультаты сохранены в analysis_result.txt")