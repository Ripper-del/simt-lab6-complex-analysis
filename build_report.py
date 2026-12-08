"""Формує звіт ЛР6 (PDF + DOCX) з evidence/ та out/events.json, out/summary.json."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "common"))
from report_lib import Report

E = "evidence/"
AUTHOR = os.environ.get("LAB_AUTHOR", "Прізвище_Ім'я")
GROUP = os.environ.get("LAB_GROUP", "ІО-00")
r = Report(6, "Комплексний аналіз проєкту з контейнеризованими сервісами", AUTHOR, GROUP, "асистент кафедри ОТ Костянтин ГРІЩЕНКО", "report")
ev = json.load(open("out/events.json", encoding="utf-8"))
sm = json.load(open("out/summary.json", encoding="utf-8"))
PH = {p.get("service", "normal"): p for p in ev["phases"]}
Z = ev["zabbix"]


def zpolls(a, b, keys=("web.test.rspcode[lab1-app,proxy]", "web.test.error[lab1-app]")):
    """Опитування вебсценарію Zabbix між часами a і b (рядки «ГГ:ХХ:СС»)."""
    out = []
    for h in Z.get("web.test.fail[lab1-app]", []):
        if a <= h["time"] <= b:
            code = next((x["value"] for x in Z.get(keys[0], []) if x["time"] == h["time"]), "—")
            err = next((x["value"] for x in Z.get(keys[1], []) if x["time"] == h["time"]), "")
            # код відповіді, а якщо його немає — текст помилки сценарію
            out.append(f"{h['time']} fail={h['value']} " + (f"код {code}" if code != "—" else f"«{err[:28]}»"))
    return out


def fr(row, name="lr6_frontend.pcap"):
    return f"кадр {row[0]} ({name}, {row[1]})" if row else "—"


r.h1("1. Мета і завдання лабораторної роботи")
r.p("Мета: закріпити навички, здобуті в ЛР1–5, шляхом комплексного аналізу роботи контейнеризованих сервісів за допомогою Docker SDK для Python, "
    "Zabbix і Wireshark.")
r.p("Завдання (високий рівень): налаштувати скрипт ЛР2 і вебсценарій Zabbix ЛР3 на маршрут GET / через проксі (застосунок виконує INCR у Redis), "
    "записати трафік у точці, доступній під час зупинок, провести три досліди (зупинка проксі, застосунку, БД) з перевіркою стану контейнера через "
    "Docker SDK та HTTP-запитом під час збою і після відновлення, зіставити результати з історією Zabbix і кадрами PCAP; для високого рівня — знайти "
    "у власному PCAP відповіді проксі на запит під час зупинки застосунку і після його запуску.")

r.h1("2. Результати виконання")
r.h2("2.1. Середовище виконання")
r.step("Версії", "sw_vers; docker compose ls; docker version; docker compose version; docker.__version__; zabbix_server -V; tshark --version", E + "00-env.txt",
       "ОС macOS 27 з Docker Desktop (Linux VM), Compose-проєкт lab1 з трьома контейнерами, Docker Engine 28.5.2, Docker Compose 2.40.3, Docker SDK для "
       "Python 7.2.0, Zabbix 7.0.10, Wireshark/tshark 4.6.6.")
r.step("Адреси учасників маршруту", "docker inspect", E + "02-addresses.txt",
       "Проксі й застосунок у lab1-frontend, застосунок і БД у lab1-backend; zabbix-server підключено до lab1-frontend (ЛР3), тому вебсценарій звертається "
       "до проксі за ім'ям proxy. Запити з хоста macOS приходять у мережу Docker з адреси шлюзу Docker Desktop 192.168.65.1.")

r.h2("2.2. Схема стенда")
r.img(E + "topology.png", "Рисунок 1 — Стенд ЛР1 з маршрутом, опублікованим портом, вузлом Zabbix і точками захоплення", 16.5)
r.p("Маршрут: клієнт → порт хоста 8080 → proxy:80 → app:8000 → db:6379. Точкою захоплення обрано мережевий простір хоста Docker (віртуальна машина "
    "Docker Desktop, nsenter -t 1 -n): там існують мости обох мереж, і вони не зникають під час зупинки будь-якого контейнера, тоді як запис у просторі "
    "контейнера (як у ЛР4) обірвався б разом із ним. Тому використано два файли: lr6_frontend.pcap (клієнт, Zabbix, проксі, застосунок) і "
    "lr6_backend.pcap (застосунок — Redis).")

r.h2("2.3. Налаштування перевірок")
r.step("Перевірений URL, скрипт, вебсценарій, захоплення", "див. experiment.py, ../LR2/netmon.py, вебсценарій lab1-app", E + "03-checks.txt",
       "Обидві перевірки спрямовано на той самий маршрут GET /, під час якого застосунок виконує INCRBY lab:hits у Redis. У вебсценарій ЛР3 додано "
       "обов'язковий рядок «hits»: успіхом вважається лише відповідь, отримана після звернення до БД. Скрипт ЛР2 у режимі monitor кожні 2 с через SSH і "
       "Docker SDK опитує стани контейнерів проєкту і виконує HTTP-запит.")
r.step("Використані фільтри Wireshark", "", E + "18-filters.txt", "Фільтри відбирають відповіді проксі, коди збоїв і обмін з Redis; для вікон збоїв додається умова на frame.time.")
r.step("Записи трафіку", "capinfos -c -u -a -e lr6_frontend.pcap lr6_backend.pcap", E + "01-capinfos.txt",
       "Обидва записи охоплюють увесь дослід (10:54:47–10:58:43 UTC): штатну роботу, три збої та перевірки відновлення.")

r.h2("2.4. Результати перевірок")
r.step("Журнал дослідів (час, Docker SDK, HTTP)", "python experiment.py", E + "04-experiment.txt",
       "Кожен сервіс зупинявся на ~43 с, два інші працювали. Під час збою контейнер за Docker SDK має стан exited; після запуску — running, а для app і db "
       "healthcheck ще у стані starting, проте HTTP уже повертає 200 і лічильник hits зростає — застосунок знову звертається до БД.", 34)
r.step("Скрипт ЛР2: рядки monitoring.csv зі зміною стану", "../LR2/netmon.py monitor --interval 2 ...", E + "06-monitoring.txt",
       "Скрипт фіксує кожен перехід: proxy=exited + ConnectionError, app=exited + 502 (перший запит — ReadTimeout, бо застосунок зупинявся під час "
       "обробки), db=exited + 503, і повернення до 200. Час у CSV — локальний (UTC+2).")
r.step("Історія опитувань Zabbix", "history.get: web.test.rspcode, web.test.fail, web.test.error, lab1.*.up", E + "05-zabbix.txt",
       "Вебсценарій опитує маршрут кожні 10 с: під час кожного збою зафіксовано 4 невдалі опитування, а елементи стану контейнерів (агент, Docker) "
       "показують 0 для зупиненого сервісу. Під час збою проксі код відповіді не записано — сценарій не зміг навіть визначити адресу proxy.", 12)
n, pp, pa, pd = PH["normal"], PH["proxy"], PH["app"], PH["db"]
t = lambda s: s[11:19]
rows = [
    [f"Штатна робота\n{t(n['http'][0]['time'])}",
     f"SDK: усі running (app, db healthy)\nHTTP: 200, hits={n['http'][0]['hits']}→{n['http'][1]['hits']}",
     "\n".join(zpolls("10:54:40", "10:55:12")[-2:]),
     f"{fr(sm['normal']['frame_fe'])}: 200 від проксі; кадр {sm['normal']['frame_be'][0]} (lr6_backend.pcap): INCRBY lab:hits 1 — обмін на всьому шляху"],
    [f"Збій проксі\nстоп {t(pp['stop_time'])}\nстарт {t(pp['start_time'])}",
     f"SDK: proxy exited (exit 0)\nпід час: {pp['http_during'][0].get('error', '')[:40]}\nпісля: 200, hits={pp['http_after']['hits']}",
     "\n".join(zpolls(t(pp["stop_time"]), t(pp["start_time"]))),
     f"під час збою кадрів з адресою проксі немає (лише FIN його з'єднань при зупинці, кадри 464–465); перша відповідь після запуску — {fr(sm['proxy']['first_after'])}"],
    [f"Збій застосунку\nстоп {t(pa['stop_time'])}\nстарт {t(pa['start_time'])}",
     f"SDK: lab1-app-1 exited\nпід час: HTTP {pa['http_during'][0]['status']}\nпісля: 200, hits={pa['http_after']['hits']}",
     "\n".join(zpolls(t(pa["stop_time"]), t(pa["start_time"]))),
     f"{sm['app']['n502']} відповідей 502 від проксі, перша — {fr(sm['app']['first502'])}; збій на ділянці проксі → застосунок"],
    [f"Збій БД\nстоп {t(pd['stop_time'])}\nстарт {t(pd['start_time'])}",
     f"SDK: db exited\nпід час: HTTP {pd['http_during'][0]['status']}\nпісля: 200, hits={pd['http_after']['hits']}",
     "\n".join(zpolls(t(pd["stop_time"]), t(pd["start_time"]))),
     f"503 від застосунку, перша — {fr(sm['db']['first503'])}; у lr6_backend.pcap немає команд Redis до запуску, першу після запуску видно в кадрі {sm['db']['resp_after'][0]}"]]
r.table(["Етап і час (UTC)", "Docker SDK і HTTP-перевірка", "Опитування Zabbix", "Кадр у Wireshark і висновок"], rows, [2.8, 3.8, 4.2, 4.6])

r.h2("2.5. Аналіз збоїв")
r.h2("Сценарій 1. Зупинка проксі")
r.step("Кадри проксі навколо збою", "tshark -r lr6_frontend.pcap -Y '<вікно збою> && ip.addr == 172.28.1.3'", E + "11-proxy.txt",
       "Після зупинки nginx закриває свої з'єднання (FIN), і далі до 10:55:59 на мості немає жодного кадру з адресою проксі. Перша відповідь 200 від проксі "
       "з'являється одразу після запуску.")
r.step("Що видно поза PCAP", "Docker SDK, web.test.error Zabbix, помилка HTTP-перевірки", E + "12-proxy-logs.txt",
       "Обміну на ділянці клієнт → проксі в PCAP немає, тому висновок підкріплено іншими спостереженнями: SDK — proxy exited; HTTP з хоста — Connection "
       "refused (порт 8080 більше не опубліковано); Zabbix — «Could not resolve host: proxy» (вбудований DNS Docker не повертає ім'я зупиненого контейнера).")
r.p("Дія: docker stop proxy. Симптом: клієнт отримує відмову в з'єднанні, Zabbix — помилку визначення імені. Ділянка: клієнт → проксі (вхідна точка "
    "маршруту). Обґрунтування: стан контейнера exited за Docker SDK і відсутність кадрів з адресою 172.28.1.3 у вікні збою. Відновлення підтверджено "
    "повторним запитом (200, hits зріс), кадром 200 у PCAP і опитуванням Zabbix fail=0 о 10:56:01.")

r.h2("Сценарій 2. Зупинка застосунку")
r.step("Відповіді 502 від проксі", "tshark -r lr6_frontend.pcap -Y '<вікно збою> && http.response.code == 502'", E + "13-app.txt",
       "Проксі приймає запити і клієнта, і Zabbix (172.28.1.4), але відповідає 502. До адреси застосунку під час збою немає нових з'єднань — "
       "проксі навіть не намагається підключитися.", 18)
r.step("Журнал проксі за той самий час", "docker logs proxy --since ... --until ...", E + "14-app-logs.txt",
       "Nginx пише «app could not be resolved (3: Host not found)»: ім'я app не визначається, бо контейнер зупинено, тож запит не передається далі.", 14)
r.p("Дія: docker stop lab1-app-1. Симптом: 502 Bad Gateway. Ділянка: проксі → застосунок. Обґрунтування: SDK — exited, кадри 502 від проксі при "
    "відсутності TCP-з'єднань із застосунком, журнал nginx. Відновлення: після запуску проксі знову отримує відповідь застосунку, кадр 200 і hits=" +
    str(pa["http_after"]["hits"]) + "; Zabbix — код 200 о 10:57:11.")

r.h2("Сценарій 3. Зупинка БД")
r.step("Відповіді 503 і обмін з Redis", "tshark -r lr6_frontend.pcap -Y '<вікно> && http.response.code == 503'; tshark -r lr6_backend.pcap -Y '<вікно> && tcp.port == 6379'", E + "16-db.txt",
       "На frontend застосунок відповідає проксі 503 (HTTP/1.0), а проксі передає 503 клієнту — ланцюжок до застосунку працює. На backend у вікні збою є "
       "лише завершення старого з'єднання з Redis (FIN і повтори FIN без відповіді), а нових команд немає; після запуску redis-py відкриває нове з'єднання "
       "(CLIENT SETINFO) і знову надсилає INCRBY.", 22)
r.step("Журнал Redis", "docker logs db", E + "17-db-logs.txt",
       "Redis запустився о 10:58:18.738 і завантажив ключ lab:hits з диска (RDB), тому лічильник після відновлення продовжив зростати.", 14)
r.p("Дія: docker stop db. Симптом: 503 SERVICE UNAVAILABLE від застосунку. Ділянка: застосунок → БД. Обґрунтування: SDK — db exited, кадри 503 від "
    "застосунку в lr6_frontend.pcap і відсутність команд Redis у lr6_backend.pcap. Відновлення: HTTP 200 з hits=" + str(pd["http_after"]["hits"]) +
    ", перша команда до Redis після запуску (кадр " + sm["db"]["resp_after"][0] + " lr6_backend.pcap), Zabbix — код 200 о 10:58:21.")

r.h2("2.6. Додаткове завдання: відповіді проксі під час зупинки застосунку і після запуску")
r.step("Дві відповіді проксі на «ручні» запити", "tshark -r lr6_frontend.pcap -Y 'http.response && ip.dst == 192.168.65.1' (найближчі до часу запитів)", E + "15-manual.txt",
       f"Під час зупинки застосунку (запит о {pa['http_during'][1]['time'][11:]}) проксі відповів кадром {sm['app']['manual502'][0]} — HTTP/1.1 502 Bad Gateway, "
       f"text/html 157 байт від nginx. Після запуску (запит о {pa['http_after']['time'][11:]}) — кадр {sm['app']['after200'][0]}: HTTP/1.1 200 OK, "
       "application/json 39 байт.", 40)
r.p(f"Що змінилось: код 502 → 200, тип тіла text/html (сторінка помилки nginx) → application/json (відповідь застосунку). Відновлення підтверджено "
    f"тим, що відповідь містить JSON з полем hits={pa['http_after']['hits']}, яке більше за значення до збою, тобто запит пройшов через застосунок до Redis. "
    "Запити скрипта відрізняються від запитів монітора ЛР2 часом (монітор надсилає запит кожні 2 с), тому обрано відповіді, найближчі до часу запиту.")

r.h1("3. Висновки")
r.p("Три досліди показали, що кожна ланка маршруту дає власний симптом: зупинка проксі — відмова в з'єднанні та помилка DNS у Zabbix (обміну в PCAP "
    "немає зовсім), зупинка застосунку — 502 від nginx з повідомленням «app could not be resolved», зупинка БД — 503 від застосунку при відсутності "
    "обміну з Redis. За кодом і точкою, звідки прийшла відповідь, збій локалізується до конкретної ділянки.")
r.p("Стан контейнерів (Docker SDK, скрипт ЛР2, елементи Zabbix lab1.*.up) показує, який сервіс зупинено, але не показує, чи працює маршрут: після "
    "запуску app і db healthcheck ще в стані starting, хоча запити вже обслуговуються. HTTP-перевірки відповідають на питання «чи працює сервіс для "
    "користувача» і дають код, за яким видно ділянку. Історія Zabbix дає незалежну шкалу часу з кроком 10 с і текст помилки; її затримка виявлення не "
    "перевищує інтервалу опитування. Аналіз трафіку показує, на якій ділянці змінився обмін і чого саме не вистачає (немає кадрів проксі, немає "
    "з'єднань з застосунком, немає команд Redis), а журнали сервісів доповнюють PCAP там, де обміну немає.")
r.p("Підпис виконавця: ____________      Підпис викладача: ____________")
print(r.build())
