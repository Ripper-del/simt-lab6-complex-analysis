#!/usr/bin/env python3
"""ЛР6: три досліди зі зупинкою proxy, app, db з перевірками Docker SDK, HTTP, Zabbix і записом трафіку."""
import argparse
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import docker
import requests

NETSHOOT = "nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
SERVICES = {"proxy": "proxy", "app": "lab1-app-1", "db": "db"}
NETS = {"frontend": "lab1-frontend", "backend": "lab1-backend"}


def now():
    """Поточний час UTC з мілісекундами."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def log(msg):
    print(f"{now()} {msg}", flush=True)


def http_check(url):
    """Один запит до проксі: код і лічильник або тип помилки з'єднання."""
    t = now()
    try:
        r = requests.get(url, timeout=5)
        try:
            hits = r.json().get("hits")
        except ValueError:
            hits = None
        return {"time": t, "status": r.status_code, "hits": hits}
    except requests.RequestException as exc:
        return {"time": t, "status": None, "error": type(exc).__name__ + ": " + str(exc).split(":")[-1].strip()[:80]}


def sdk_state(client, name):
    """Стан контейнера за Docker SDK (status і health)."""
    c = client.containers.get(name)
    c.reload()
    st = c.attrs["State"]
    return {"time": now(), "status": st["Status"], "health": st.get("Health", {}).get("Status", "-"),
            "exit_code": st.get("ExitCode"), "ip": {n: d["IPAddress"] for n, d in c.attrs["NetworkSettings"]["Networks"].items()}}


class Zabbix:
    """Мінімальний клієнт JSON-RPC API Zabbix (облікові дані з .env ЛР3)."""

    def __init__(self, url, env_path):
        self.url, self.n, self.token = url, 0, None
        env = dict(l.split("=", 1) for l in Path(env_path).read_text().splitlines() if "=" in l)
        self.token = self.call("user.login", {"username": "Admin", "password": env["ZBX_ADMIN_PASSWORD"]})

    def call(self, method, params):
        self.n += 1
        h = {"Content-Type": "application/json-rpc"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        d = requests.post(self.url, json={"jsonrpc": "2.0", "method": method, "params": params, "id": self.n}, headers=h, timeout=15).json()
        if "error" in d:
            raise RuntimeError(d["error"])
        return d["result"]


def setup_zabbix(z, url_required):
    """Вебсценарій ЛР3 на маршрут GET /: код 200 і рядок hits (ознака звернення до БД)."""
    t = z.call("httptest.get", {"filter": {"name": "lab1-app"}, "selectSteps": "extend", "output": ["httptestid", "delay"]})[0]
    step = t["steps"][0]
    if step["required"] != url_required:
        z.call("httptest.update", {"httptestid": t["httptestid"], "steps": [{"name": step["name"], "url": step["url"], "status_codes": "200",
                                                                             "required": url_required, "timeout": step["timeout"], "no": 1}]})
    return z.call("httptest.get", {"filter": {"name": "lab1-app"}, "selectSteps": ["name", "url", "status_codes", "required"],
                                   "output": ["name", "delay", "retries"]})[0]


def zabbix_history(z, t_from, t_till):
    """Історія опитувань вебсценарію і станів контейнерів за проміжок часу."""
    keys = ["web.test.rspcode[lab1-app,proxy]", "web.test.fail[lab1-app]", "web.test.error[lab1-app]",
            "lab1.proxy.up", "lab1.app.up", "lab1.db.up"]
    out = {}
    for it in z.call("item.get", {"output": ["itemid", "key_", "value_type"], "webitems": True, "filter": {"key_": keys}}):
        hist = z.call("history.get", {"itemids": it["itemid"], "history": int(it["value_type"]), "time_from": int(t_from),
                                      "time_till": int(t_till) + 1, "sortfield": "clock", "sortorder": "ASC", "output": "extend"})
        out[it["key_"]] = [{"time": datetime.fromtimestamp(int(h["clock"]) + int(h["ns"]) / 1e9, timezone.utc).strftime("%H:%M:%S"),
                            "clock": int(h["clock"]), "value": h["value"]} for h in hist]
    return out


def bridge(client, net):
    """Ім'я мосту Linux для мережі Docker: br-<перші 12 символів ID>."""
    return "br-" + client.networks.get(net).id[:12]


def cap_start(name, iface, fname, pcap_dir):
    """tcpdump у мережевому просторі хоста Docker (PID 1 віртуальної машини) на мості мережі."""
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", name, "--privileged", "--pid=host", "-v", f"{pcap_dir}:/cap", NETSHOOT,
                    "nsenter", "-t", "1", "-n", "tcpdump", "-i", iface, "-U", "-Z", "root", "-w", f"/cap/{fname}"], check=True, capture_output=True)


def cap_stop(name):
    subprocess.run(["docker", "stop", name], capture_output=True)
    out = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
    subprocess.run(["docker", "rm", name], capture_output=True)
    return (out.stdout + out.stderr).strip().splitlines()[-2:]


def wait_recovered(client, url, before_hits, timeout=90):
    """Чекаємо, доки запит знову дає 200 і лічильник зростає (застосунок звертається до БД)."""
    end = time.time() + timeout
    while time.time() < end:
        r = http_check(url)
        if r.get("status") == 200 and r.get("hits") is not None and (before_hits is None or r["hits"] > before_hits):
            return r
        time.sleep(1)
    return r


def main():
    p = argparse.ArgumentParser(description="Досліди ЛР6")
    p.add_argument("--url", default="http://127.0.0.1:8080/")
    p.add_argument("--zabbix", default="http://localhost:8081/api_jsonrpc.php")
    p.add_argument("--lr3-env", default="../LR3/.env")
    p.add_argument("--lr2", default="../LR2")
    p.add_argument("--outage", type=int, default=40, help="тривалість кожного збою, с (вебсценарій — 10 с)")
    p.add_argument("--pause", type=int, default=25, help="пауза після відновлення, с")
    a = p.parse_args()
    out = Path("out"); out.mkdir(exist_ok=True)
    pcap = Path("pcap").resolve(); pcap.mkdir(exist_ok=True)
    client = docker.from_env()
    z = Zabbix(a.zabbix, a.lr3_env)
    ev = {"setup": {"web_scenario": setup_zabbix(z, "hits"), "url": a.url,
                    "bridges": {k: bridge(client, v) for k, v in NETS.items()}}, "phases": []}
    log(f"вебсценарій: {ev['setup']['web_scenario']}")

    # запис трафіку на мостах frontend і backend
    for k, iface in ev["setup"]["bridges"].items():
        cap_start(f"lr6-cap-{k}", iface, f"lr6_{k}.pcap", str(pcap))
    # скрипт ЛР2 у режимі моніторингу (через SSH і Docker SDK)
    mon_csv = out / "monitoring.csv"
    mon_csv.unlink(missing_ok=True)
    lr2 = Path(a.lr2)
    mon = subprocess.Popen([str(lr2 / ".venv/bin/python"), str(lr2 / "netmon.py"), "monitor", "--interval", "2", "--proxy-url", a.url,
                            "--key", str(lr2 / ".state/client_key"), "--known-hosts", str(lr2 / ".state/known_hosts"),
                            "--monitoring", str(mon_csv)], stdout=open(out / "monitor.log", "w"), stderr=subprocess.STDOUT)
    t_begin = time.time()
    time.sleep(4)

    # штатна робота
    normal = {"name": "штатна робота", "sdk": {s: sdk_state(client, c) for s, c in SERVICES.items()}, "http": [http_check(a.url), http_check(a.url)]}
    ev["phases"].append(normal)
    log(f"штатно: {normal['http']}")
    time.sleep(a.pause)

    for svc, cname in SERVICES.items():
        ph = {"name": f"збій {svc}", "service": svc, "container": cname}
        before = http_check(a.url)
        c = client.containers.get(cname)
        ph["stop_time"] = now(); c.stop(timeout=5)
        log(f"зупинено {cname}")
        time.sleep(3)
        ph["sdk_during"] = sdk_state(client, cname)
        ph["http_during"] = [http_check(a.url)]
        # «ручний» запит посередині збою
        time.sleep(a.outage / 2)
        ph["http_during"].append(http_check(a.url))
        log(f"під час збою: {ph['sdk_during']['status']} {ph['http_during']}")
        time.sleep(a.outage / 2)
        ph["start_time"] = now(); c.start()
        log(f"запущено {cname}")
        ph["http_after"] = wait_recovered(client, a.url, before.get("hits"))
        ph["sdk_after"] = sdk_state(client, cname)
        ph["http_after_2"] = http_check(a.url)
        log(f"після відновлення: {ph['sdk_after']['status']}/{ph['sdk_after']['health']} {ph['http_after']}")
        ev["phases"].append(ph)
        time.sleep(a.pause)

    t_end = time.time()
    mon.send_signal(signal.SIGINT); mon.wait(timeout=10)
    for k in NETS:
        ev["setup"][f"tcpdump_{k}"] = cap_stop(f"lr6-cap-{k}")
    # Zabbix пише історію із затримкою, тому чекаємо один інтервал
    time.sleep(15)
    ev["zabbix"] = zabbix_history(z, t_begin - 5, t_end + 15)
    ev["begin"], ev["end"] = datetime.fromtimestamp(t_begin, timezone.utc).isoformat(), datetime.fromtimestamp(t_end, timezone.utc).isoformat()
    (out / "events.json").write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
    log("результати: out/events.json, out/monitoring.csv, pcap/lr6_frontend.pcap, pcap/lr6_backend.pcap")


if __name__ == "__main__":
    sys.exit(main())
