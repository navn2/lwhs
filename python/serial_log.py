#!/usr/bin/env python3
"""
serial_log.py - capture the client board's CSV lines into results/<mode>.csv

  python3 serial_log.py PORT            e.g. /dev/ttyUSB0 or COM5
  python3 serial_log.py PORT --reset    also reset the board first (start a fresh run)

Stops automatically when the board prints its DONE line. Everything the
board prints also goes to results/raw_<mode>.log, so nothing is lost.
Needs: pip install pyserial
"""
import os
import sys
import time

import serial

port = sys.argv[1]
ser = serial.Serial(port, 115200, timeout=1)
if "--reset" in sys.argv:          # pulse EN via RTS, like idf.py monitor does
    ser.dtr = False
    ser.rts = True
    time.sleep(0.1)
    ser.rts = False

os.makedirs("results", exist_ok=True)
csv_file = raw_file = None
mode = None
rows = 0
print(f"listening on {port} ... (Ctrl+C to stop)")
try:
    while True:
        line = ser.readline().decode(errors="replace").rstrip()
        if not line:
            continue
        if raw_file:
            raw_file.write(line + "\n")
        if line.startswith("CLIENT mode="):
            mode = line.split("mode=")[1].split()[0]
            csv_file = open(f"results/{mode}.csv", "w")
            raw_file = open(f"results/raw_{mode}.log", "w")
            raw_file.write(line + "\n")
            print(f"recording mode '{mode}' -> results/{mode}.csv")
        elif line.startswith("CSV,") and csv_file:
            csv_file.write(line[4:] + "\n")
            csv_file.flush()
            if not line.startswith("CSV,mode"):
                rows += 1
                print(f"\r{rows} rows", end="", flush=True)
        elif line.startswith("DONE"):
            print("\n" + line)
            break
        elif "HANDSHAKE_FAIL" in line or "Guru Meditation" in line:
            print("\n!!", line)
except KeyboardInterrupt:
    pass
finally:
    for f in (csv_file, raw_file):
        if f:
            f.close()
    print(f"\nsaved {rows} rows")
