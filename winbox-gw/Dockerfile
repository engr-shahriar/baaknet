# IlmAIS AccessHub WinBox gateway: WinBox for Linux (downloaded from mikrotik.com at start) on per-session virtual
# screens (Xvfb + matchbox), shared over VNC (x11vnc) to guacd. See gateway.py.
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      xvfb x11vnc matchbox-window-manager ca-certificates fonts-dejavu-core fontconfig \
      libgl1 libegl1 libglib2.0-0 libdbus-1-3 libfontconfig1 libfreetype6 libxkbcommon0 libxkbcommon-x11-0 \
      libxcb1 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 \
      libxcb-shape0 libxcb-xinerama0 libxcb-xkb1 libxcb-xfixes0 libxcb-sync1 libxcb-shm0 libxrender1 libxi6 \
      libsm6 libice6 libx11-xcb1 libxext6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10002 -m -s /usr/sbin/nologin winbox \
    && mkdir -p /opt/winbox /tmp/.X11-unix && chmod 1777 /tmp/.X11-unix && chown winbox:winbox /opt/winbox
COPY winbox-gw/gateway.py /app/gateway.py
USER winbox
ENV WINBOX_DIR=/opt/winbox PYTHONUNBUFFERED=1
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"]
CMD ["python", "/app/gateway.py"]
