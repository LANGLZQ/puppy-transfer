#!/usr/bin/env python3
"""小狗传文件入口：无参数开界面，子命令见 --help。"""
import sys

from transfercore.cli import main

if __name__ == "__main__":
    sys.exit(main())
