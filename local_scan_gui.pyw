#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""双击入口：用带 tkinter 的 Python 启动优选 IP 扫描器窗口。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from local_scan_gui import main  # noqa: E402

if __name__ == "__main__":
    main()
