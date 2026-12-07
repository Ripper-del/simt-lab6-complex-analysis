#!/usr/bin/env python3
"""ЛР6: пошук кадрів штатного обміну та збоїв у власних PCAP за часом дослідів, журнали сервісів і зведена таблиця."""
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

NETSHOOT = "nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
E = Path("evidence"); E.mkdir(exist_ok=True)
ev = json.load(open("out/events.json", encoding="utf-8"))
PH = {p.get("service", "normal"): p for p in ev["phases"]}
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "_ws.col.Protocol", "_ws.col.Info"]


def epoch(s):
    """«2026-12-08 10:55:16.133» (UTC) → секунди епохи."""
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()


def hms(t):
    return datetime.fromtimestamp(float(t), timezone.utc).strftime("%H:%M:%S.%f")[:-3]


def tshark(pcap, flt, *extra):
    """tshark з образу netshoot; повертає рядки полів «номер | час | адреси | протокол | опис»."""
    cmd = ["docker", "run", "--rm", "-e", "TZ=UTC", "-v", f"{Path('pcap').resolve()}:/cap:ro", NETSHOOT, "tshark", "-r", f"/cap/{pcap}"]
    if flt:
        cmd += ["-Y", flt]
    if extra:
        cmd += list(extra)
    else:
        cmd += ["-T", "fields", "-E", "separator=|"] + sum([["-e", f] for f in FIELDS], [])
    out = subprocess.run(cmd, capture_output=True, text=True).stdout.strip().splitlines()
    if extra:
        return out
    rows = []
    for ln in out:
        c = ln.split("|")
        rows.append([c[0], hms(c[1])] + c[2:])
    return rows


def fmt(rows, limit=12):
    """Рядки для звіту: номер, час UTC, src:port → dst:port, протокол, опис."""
    out = [f"{r[0]:>5} | {r[1]} | {r[2]}:{r[3]} → {r[4]}:{r[5]} | {r[6]} | {r[7][:70]}" for r in rows[:limit]]
    if len(rows) > limit:
        out.append(f"... (усього {len(rows)} кадрів)")
    return "\n".join(out) if out else "(кадрів немає)"


def window(a, b):
    return f"frame.time_epoch >= {epoch(a):.3f} && frame.time_epoch <= {epoch(b):.3f}"


def save(name, cmd, text):
    (E / f"{name}.txt").write_text(f"$ {cmd}\n{text}\n", encoding="utf-8")


def logs(container, a, b):
    """Журнал контейнера за проміжок часу."""
    since, until = a.replace(" ", "T")[:19] + "Z", b.replace(" ", "T")[:19] + "Z"
    r = subprocess.run(["docker", "logs", "--timestamps", "--since", since, "--until", until, container], capture_output=True, text=True)
    return "\n".join(l[:200] for l in (r.stdout + r.stderr).strip().splitlines()[-12:])


fe, be = "lr6_frontend.pcap", "lr6_backend.pcap"
summary = {}
# загальні відомості
info = subprocess.run(["docker", "run", "--rm", "-e", "TZ=UTC", "-v", f"{Path('pcap').resolve()}:/cap:ro", NETSHOOT, "capinfos", "-c", "-u", "-a", "-e", f"/cap/{fe}", f"/cap/{be}"],
                      capture_output=True, text=True).stdout
save("01-capinfos", "capinfos -c -u -a -e lr6_frontend.pcap lr6_backend.pcap", info.strip())
ip = {k: v for k, v in ev["phases"][0]["sdk"]["proxy"]["ip"].items()}
zbx_ip = subprocess.run(["docker", "inspect", "-f", "{{(index .NetworkSettings.Networks \"lab1-frontend\").IPAddress}}", "lab3-zabbix-server-1"],
                        capture_output=True, text=True).stdout.strip()
save("02-addresses", "docker inspect (адреси учасників маршруту)",
     "\n".join([f"{s}: {d['ip']}" for s, d in ev["phases"][0]["sdk"].items()] + [f"zabbix-server (lab1-frontend): {zbx_ip}", "клієнт curl/netmon (шлюз Docker Desktop): 192.168.65.1"]))

# штатна робота: HTTP 200 проксі → клієнт і команда INCRBY застосунку в БД
n = PH["normal"]; t0 = n["http"][0]["time"]; t1 = PH["proxy"]["stop_time"]
w = window(t0[:-4] + ".000", t1)
rows = tshark(fe, f"{w} && http.response && ip.src == {ip['lab1-frontend']}")
rows_db = tshark(be, f"{w} && resp")
save("10-normal", f"tshark -r {fe} -Y '<вікно штатної роботи> && http.response && ip.src == proxy'; tshark -r {be} -Y '<вікно> && resp'",
     "frontend:\n" + fmt(rows, 8) + "\nbackend:\n" + fmt(rows_db, 6))
summary["normal"] = {"frame_fe": rows[0] if rows else None, "frame_be": next((r for r in rows_db if "INCR" in r[7]), None)}

# збій проксі
p = PH["proxy"]; w = window(p["stop_time"], p["start_time"])
inside = tshark(fe, f"{w} && ip.addr == {ip['lab1-frontend']}")
last = tshark(fe, f"frame.time_epoch < {epoch(p['stop_time']) + 2:.3f} && ip.addr == {ip['lab1-frontend']} && tcp")[-3:]
first = tshark(fe, f"frame.time_epoch > {epoch(p['start_time']):.3f} && http.response && ip.src == {ip['lab1-frontend']}")[:2]
save("11-proxy", f"tshark -r {fe} -Y '<вікно {p['stop_time'][11:19]}–{p['start_time'][11:19]}> && ip.addr == proxy'",
     "останні кадри проксі перед зупинкою:\n" + fmt(last) + f"\nкадри з участю проксі під час збою: {len(inside)}\n" + fmt(inside, 6) +
     "\nперші HTTP-відповіді проксі після запуску:\n" + fmt(first))
save("12-proxy-logs", "стан контейнера за Docker SDK; помилка вебсценарію Zabbix (web.test.error); помилка HTTP-перевірки",
     f"Docker SDK {p['sdk_during']['time'][11:]}: proxy status={p['sdk_during']['status']} exit_code={p['sdk_during']['exit_code']}" + "\nZabbix web.test.error: " +
     "; ".join(f"{h['time']} {h['value']}" for h in ev["zabbix"].get("web.test.error[lab1-app]", []) if "proxy" in h["value"])[:300] +
     f"\nHTTP-перевірка: {p['http_during'][0]['time'][11:]} {p['http_during'][0].get('error')}")
summary["proxy"] = {"inside": len(inside), "last": last[-1] if last else None, "first_after": first[0] if first else None}

# збій застосунку: 502 від проксі
p = PH["app"]; w = window(p["stop_time"], p["start_time"])
r502 = tshark(fe, f"{w} && http.response.code == 502")
syn_app = tshark(fe, f"{w} && ip.dst == {p['sdk_during']['ip'].get('lab1-frontend') or ev['phases'][0]['sdk']['app']['ip']['lab1-frontend']} && tcp")
after = tshark(fe, f"frame.time_epoch > {epoch(p['start_time']):.3f} && http.response && ip.src == {ip['lab1-frontend']}")[:3]
save("13-app", f"tshark -r {fe} -Y '<вікно {p['stop_time'][11:19]}–{p['start_time'][11:19]}> && http.response.code == 502'",
     f"відповіді 502 під час збою: {len(r502)}\n" + fmt(r502, 8) + f"\nTCP-кадрів до адреси застосунку під час збою: {len(syn_app)}\n" +
     "перші HTTP-відповіді проксі після запуску застосунку:\n" + fmt(after))
save("14-app-logs", "docker logs proxy (вікно збою застосунку)", logs("proxy", p["stop_time"], p["start_time"]))
# високий рівень: відповіді проксі на «ручні» запити до клієнта 192.168.65.1
manual = p["http_during"][1]["time"]; rec = p["http_after"]["time"]
def nearest(t, code):
    # відповідь, найближча за часом до запиту скрипта (монітор ЛР2 теж надсилає запити кожні 2 с)
    rs = tshark(fe, f"http.response.code == {code} && ip.dst == 192.168.65.1 && frame.time_epoch >= {epoch(t) - 1:.3f} && frame.time_epoch <= {epoch(t) + 1:.3f}")
    return min(rs, key=lambda r: abs(epoch("2026-12-08 " + r[1]) - epoch(t))) if rs else None
f502, f200 = nearest(manual, 502), nearest(rec, 200)
detail = []
for f in (f502, f200):
    if f:
        detail += tshark(fe, f"frame.number == {f[0]}", "-V", "-O", "http")[-14:]
save("15-manual", f"tshark -r {fe} -Y 'http.response && ip.dst == 192.168.65.1' біля {manual[11:]} і {rec[11:]}",
     f"запит під час зупинки застосунку ({manual[11:]}): кадр {f502[0] if f502 else '-'}\n" + fmt([f502] if f502 else []) +
     f"\nзапит після запуску ({rec[11:]}): кадр {f200[0] if f200 else '-'}\n" + fmt([f200] if f200 else []) + "\n--- деталі HTTP обох кадрів:\n" +
     "\n".join(l for l in detail if l.strip() and not l.startswith("Frame")))
summary["app"] = {"n502": len(r502), "first502": r502[0] if r502 else None, "manual502": f502, "after200": f200, "after_first": after[0] if after else None}

# збій БД: 503 від застосунку і відсутність обміну з Redis
p = PH["db"]; w = window(p["stop_time"], p["start_time"])
r503 = tshark(fe, f"{w} && http.response.code == 503")
resp_in = tshark(be, f"{w} && tcp.port == 6379")
resp_after = tshark(be, f"frame.time_epoch > {epoch(p['start_time']):.3f} && resp")[:4]
save("16-db", f"tshark -r {fe} -Y '<вікно> && http.response.code == 503'; tshark -r {be} -Y '<вікно> && tcp.port == 6379'",
     f"відповіді 503 під час збою (frontend): {len(r503)}\n" + fmt(r503, 8) + f"\nкадрів з портом 6379 під час збою (backend): {len(resp_in)}\n" + fmt(resp_in, 6) +
     "\nперші команди Redis після запуску БД (backend):\n" + fmt(resp_after))
save("17-db-logs", "docker logs db (зупинка і запуск Redis)", logs("db", p["stop_time"][:17] + "00.000", p["start_time"][:17] + "59.999"))
summary["db"] = {"n503": len(r503), "first503": r503[0] if r503 else None, "resp_in": len(resp_in), "resp_after": resp_after[0] if resp_after else None}

# фільтри для Wireshark
save("18-filters", "використані фільтри відображення", "\n".join([
    "http.response && ip.src == 172.28.1.3          # відповіді проксі (штатно 200)",
    "http.response.code == 502                       # проксі не знайшов застосунок",
    "http.response.code == 503                       # застосунок без БД",
    "resp || tcp.port == 6379                        # обмін застосунку з Redis (lr6_backend.pcap)",
    "ip.addr == 172.28.1.3 && frame.time >= ...      # обмін проксі у вікні збою",
    "http.response && ip.dst == 192.168.65.1         # відповіді проксі клієнту (дод. завдання)"]))
# середовище, перевірки та історія Zabbix
def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


save("00-env", "версії ОС, Docker, Compose, Docker SDK, Zabbix, tshark", "\n".join([
    sh("sw_vers | head -2 | tr '\\n' ' '"), "Compose-проєкт: " + sh("docker compose ls --filter name=lab1 --format json | python3 -c \"import json,sys;d=json.load(sys.stdin)[0];print(d['Name'],d['Status'])\""),
    "Docker Engine " + sh("docker version --format '{{.Server.Version}}'"), sh("docker compose version"),
    "Docker SDK for Python " + sh("../LR2/.venv/bin/python -c 'import docker;print(docker.__version__)'"),
    "Zabbix " + sh("docker exec lab3-zabbix-server-1 zabbix_server -V | head -1"),
    sh(f"docker run --rm {NETSHOOT} tshark --version | head -1")]))
ws = ev["setup"]["web_scenario"]
save("03-checks", "налаштування перевірок маршруту GET / через проксі", "\n".join([
    f"URL скрипта ЛР2 і HTTP-перевірок: {ev['setup']['url']}",
    "скрипт ЛР2: python ../LR2/netmon.py monitor --interval 2 --proxy-url http://127.0.0.1:8080/ --monitoring out/monitoring.csv",
    f"вебсценарій Zabbix: {ws['name']}, інтервал {ws['delay']}, спроб {ws['retries']}, крок {ws['steps'][0]['name']}: {ws['steps'][0]['url']}, "
    f"коди {ws['steps'][0]['status_codes']}, обов'язковий рядок «{ws['steps'][0]['required']}»",
    f"захоплення: tcpdump на мостах {ev['setup']['bridges']['frontend']} (lab1-frontend) і {ev['setup']['bridges']['backend']} (lab1-backend) у мережевому просторі хоста Docker (nsenter -t 1 -n)"]))
lines = ["час (UTC) | дія / перевірка | результат"]
for ph in ev["phases"]:
    if "service" not in ph:
        lines += [f"{h['time'][11:]} | HTTP штатно | {h['status']} hits={h['hits']}" for h in ph["http"]]
        lines += [f"{d['time'][11:]} | SDK {s} | {d['status']}/{d['health']}" for s, d in ph["sdk"].items()]
        continue
    lines.append(f"{ph['stop_time'][11:]} | зупинка {ph['container']} | —")
    lines.append(f"{ph['sdk_during']['time'][11:]} | SDK {ph['container']} | {ph['sdk_during']['status']} (exit {ph['sdk_during']['exit_code']})")
    lines += [f"{h['time'][11:]} | HTTP під час збою | {h.get('status') or h.get('error')}" for h in ph["http_during"]]
    lines.append(f"{ph['start_time'][11:]} | запуск {ph['container']} | —")
    lines.append(f"{ph['http_after']['time'][11:]} | HTTP після запуску | {ph['http_after']['status']} hits={ph['http_after'].get('hits')}")
    lines.append(f"{ph['sdk_after']['time'][11:]} | SDK {ph['container']} | {ph['sdk_after']['status']}/{ph['sdk_after']['health']}")
save("04-experiment", "python experiment.py (журнал дослідів з out/events.json)", "\n".join(lines))
zl = []
for k in ("web.test.rspcode[lab1-app,proxy]", "web.test.fail[lab1-app]", "web.test.error[lab1-app]", "lab1.proxy.up", "lab1.app.up", "lab1.db.up"):
    zl.append(k + ": " + ", ".join(f"{h['time']}={h['value'][:30]}" for h in ev["zabbix"].get(k, [])))
save("05-zabbix", "history.get для елементів вебсценарію і станів контейнерів (час UTC)", "\n".join(zl))
mon = Path("out/monitoring.csv").read_text(encoding="utf-8").splitlines()
keep = [mon[0]] + [l for i, l in enumerate(mon[1:]) if i == 0 or l.split(",")[1:3] != mon[i].split(",")[1:3]]
save("06-monitoring", "out/monitoring.csv — рядки зі зміною стану (час локальний, UTC+2)", "\n".join(keep))

Path("out/summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(summary, ensure_ascii=False, indent=1))
