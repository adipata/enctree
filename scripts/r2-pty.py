#!/usr/bin/env python3
"""Runs r2 under a pseudo-terminal that answers the cursor position query,
feeds it the lines appended to a command file, and logs what it prints."""
import os, pty, select, sys, time

binary, command_file, log_file = sys.argv[1:4]
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm"
    os.execv(binary, [binary])
open(command_file, "a").close()
sent = 0
log = open(log_file, "wb", buffering=0)
last = time.time()
while True:
    ready, _, _ = select.select([fd], [], [], 0.2)
    if ready:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        log.write(data)
        # ESC[6n: where is the cursor? Answer: row 1, column 1.
        for _ in range(data.count(b"\x1b[6n")):
            os.write(fd, b"\x1b[1;1R")
        last = time.time()
    elif time.time() - last > 0.5:
        lines = open(command_file).read().split("\n")[:-1]
        if sent < len(lines):
            line = lines[sent]
            sent += 1
            if line == "@quit":
                break
            os.write(fd, line.encode() + b"\r")
            last = time.time()
