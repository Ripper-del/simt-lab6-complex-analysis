"""Схема стенда ЛР6: маршрут клієнт → проксі → застосунок → БД, перевірки і точки захоплення."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


def box(ax, x, y, w, h, text, fc, ec="black"):
    # прямокутник вузла з підписом
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.03", fc=fc, ec=ec, lw=1.3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=8.5)


def arrow(ax, a, b, text, color="black", dy=0.18, style="->", ls="-"):
    # стрілка з підписом
    ax.annotate("", xy=b, xytext=a, arrowprops=dict(arrowstyle=style, lw=1.8, color=color, ls=ls))
    ax.text((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + dy, text, ha="center", fontsize=8, color=color)


fig, ax = plt.subplots(figsize=(12, 6))
ax.set_xlim(0, 12); ax.set_ylim(0, 6); ax.axis("off")
ax.add_patch(FancyBboxPatch((2.4, 0.4), 5.2, 4.6, boxstyle="round,pad=0.02", fc="#eaf2fb", ec="#5b8bd0", ls="--"))
ax.text(4.4, 4.75, "lab1-frontend 172.28.1.0/24 (міст br-6c804b009f73)", ha="center", fontsize=8.5, color="#2c5aa0")
ax.add_patch(FancyBboxPatch((7.0, 0.4), 4.8, 3.2, boxstyle="round,pad=0.02", fc="#fdf1e4", ec="#d08a3b", ls="--", alpha=0.7))
ax.text(9.6, 3.35, "lab1-backend 172.28.2.0/24, internal (br-d10cf1b5af46)", ha="center", fontsize=8.5, color="#a0601c")

box(ax, 0.1, 2.0, 1.9, 1.3, "хост macOS\ncurl, experiment.py\nnetmon.py (ЛР2)\n192.168.65.1", "#ffffff")
box(ax, 2.8, 2.0, 1.8, 1.0, "proxy (nginx)\n172.28.1.3:80\nпорт хоста 8080", "#d6e6f7")
box(ax, 5.6, 2.0, 1.9, 1.0, "app (gunicorn)\n172.28.1.2 / 172.28.2.3\n:8000", "#d9f0d9")
box(ax, 9.4, 2.0, 1.8, 1.0, "db (redis)\n172.28.2.2:6379", "#f7e3cd")
box(ax, 2.8, 3.5, 1.8, 0.9, "zabbix-server\n172.28.1.4\nвебсценарій 10 с", "#fff2cc", "#b8860b")
box(ax, 0.1, 4.2, 1.9, 1.1, "lab2-sshhost\n(SSH 127.0.0.1:2222)\nDocker SDK / CLI", "#f0f0f0")

arrow(ax, (2.0, 2.6), (2.8, 2.6), "GET / :8080")
arrow(ax, (4.6, 2.5), (5.6, 2.5), "HTTP/1.0 :8000")
arrow(ax, (7.5, 2.5), (9.4, 2.5), "INCRBY lab:hits")
arrow(ax, (3.7, 3.5), (3.7, 3.0), "", "#b8860b")
ax.text(4.25, 3.22, "GET http://proxy/", fontsize=7.5, color="#b8860b")
arrow(ax, (1.05, 3.3), (1.05, 4.2), "SSH", "#555555", dy=0.0)
# точки захоплення
ax.text(4.4, 1.0, "tcpdump -i br-6c804b009f73\nlr6_frontend.pcap", ha="center", fontsize=8, color="#b00020", bbox=dict(fc="white", ec="#b00020"))
ax.text(9.6, 1.0, "tcpdump -i br-d10cf1b5af46\nlr6_backend.pcap", ha="center", fontsize=8, color="#b00020", bbox=dict(fc="white", ec="#b00020"))
ax.text(6.0, 5.55, "Захоплення в мережевому просторі хоста Docker (nsenter -t 1 -n) — доступне під час зупинки будь-якого контейнера",
        ha="center", fontsize=9, color="#b00020")
plt.tight_layout()
plt.savefig("evidence/topology.png", dpi=150)
