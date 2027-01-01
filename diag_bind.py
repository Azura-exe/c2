#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
diag_bind.py - cek kenapa KryptonC2 gagal bind port.

Jalankan dari folder KryptonC2:
    python diag_bind.py

Skrip ini cuma nyoba bind socket (tidak menjalankan C2 / tidak kirim traffic
kemana-mana) lalu nampilin error aslinya + siapa yang megang port itu.
"""

import json
import os
import socket
import subprocess
import sys

HINTS = {
    10048: "port sudah dipakai proses lain (WSAEADDRINUSE)",
    10013: "akses ditolak / port masuk 'excluded port range' Hyper-V/WSL/Docker (WSAEACCES)",
    10049: "IP tidak ada di komputer ini (WSAEADDRNOTAVAIL)",
    10022: "parameter bind tidak valid (WSAEINVAL)",
    10061: "koneksi ditolak (WSAECONNREFUSED) - ini artinya port TIDAK dipakai",
    98: "port sudah dipakai proses lain (EADDRINUSE)",
    99: "IP tidak ada di komputer ini (EADDRNOTAVAIL)",
    13: "permission denied (EACCES) - port < 1024 butuh root/admin",
    22: "parameter bind tidak valid (EINVAL)",
}


def load_cfg():
    here = os.path.dirname(os.path.abspath(__file__))
    cfg = os.path.join(here, "src", "config.json")
    if not os.path.exists(cfg):
        print(f"[!] src/config.json tidak ketemu di {here}")
        sys.exit(1)
    with open(cfg, encoding="utf-8") as f:
        data = json.load(f)
    host = data.get("cnc_host") or "0.0.0.0"
    port = int(data.get("cnc_port", 5511))
    print(f"[i] config -> cnc_host={host!r}  cnc_port={port}")
    return host, port


def try_bind(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    if os.name == "nt":
        opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if opt is not None:
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, 1)
            except OSError:
                pass
    else:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        s.listen()
        return True, None
    except OSError as e:
        return False, e
    finally:
        if True:
            try:
                s.close()
            except OSError:
                pass


def show(host, port):
    ok, err = try_bind(host, port)
    if ok:
        print(f"[OK ] bind {host}:{port}  berhasil")
    else:
        code = getattr(err, "winerror", None) or getattr(err, "errno", None)
        print(f"[ERR] bind {host}:{port}  ->  [{code}] {err}")
        hint = HINTS.get(code)
        if hint:
            print(f"       sebab: {hint}")
    return ok


def win_checks(port):
    if os.name != "nt":
        return
    print("\n--- netstat: siapa yang pakai port ini ---")
    try:
        out = subprocess.run(
            ["netstat", "-ano"], capture_output=True, text=True, timeout=20
        ).stdout
        lines = [l for l in out.splitlines() if f":{port} " in l or l.rstrip().endswith(f":{port}")]
        if lines:
            for l in lines:
                print("   ", l.strip())
            pids = set()
            for l in lines:
                parts = l.split()
                if parts and parts[-1].isdigit():
                    pids.add(parts[-1])
            for pid in pids:
                name = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                    capture_output=True, text=True, timeout=20,
                ).stdout.strip()
                if name:
                    print(f"    PID {pid}: {name}")
        else:
            print("    (tidak ada yang listen di port ini)")
    except Exception as e:
        print("    gagal jalanin netstat:", e)

    print("\n--- excluded port ranges (Hyper-V / WSL / Docker suka makan port) ---")
    try:
        out = subprocess.run(
            ["netsh", "interface", "ipv4", "show", "excludedportrange", "protocol=tcp"],
            capture_output=True, text=True, timeout=20,
        ).stdout
        print(out.strip() or "(kosong)")
    except Exception as e:
        print("    gagal jalanin netsh:", e)


def main():
    host, port = load_cfg()
    print()

    ok = show(host, port)
    if not ok and host not in ("0.0.0.0", ""):
        print("  coba host alternatif:")
        show("0.0.0.0", port)
    elif not ok:
        print("  coba loopback (buat lihat apakah cuma 0.0.0.0 yang bermasalah):")
        show("127.0.0.1", port)

    print("\n--- scan 20 port berikutnya ---")
    free = []
    for p in range(port + 1, port + 21):
        ok2, _ = try_bind("0.0.0.0", p)
        if ok2:
            free.append(p)
            if len(free) >= 5:
                break
    if free:
        print("    port bebas:", ", ".join(map(str, free)))
        print(f"    -> ganti \"cnc_port\" di src/config.json ke salah satu (misal {free[0]})")
    else:
        print("    20 port berikutnya juga kepakai semua (aneh, cek firewall/antivirus)")

    win_checks(port)

    print("\n--- ringkas ---")
    if ok:
        print("    bind normal di config sekarang. Kalau main.py masih gagal, "
              "kemungkinan ada instance lain yang jalan duluan / antivirus blokir.")
    else:
        print("    port tidak bisa dipakai. Lihat 'sebab' di atas + daftar PID di netstat.")


if __name__ == "__main__":
    main()
