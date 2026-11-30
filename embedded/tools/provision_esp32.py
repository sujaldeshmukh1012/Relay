#!/usr/bin/env python3
"""Send a provisioning blob to the RELAY ESP32 console and print the reply.
usage: provision_esp32.py <port> <blob-hex-file>   (run with pio's python: ~/.platformio/penv/bin/python, has pyserial)
Blob comes from `relay-tool provision-blob <authority-dir> <device-cose-key-hex>`. The board must not be held open by a serial monitor.
Opening the USB-Serial/JTAG port can reset the chip, so the script waits for the boot console banner before sending."""
import sys, time, serial
port, path = sys.argv[1], sys.argv[2]
blob = open(path).read().strip()
def lines(s, secs):
    end = time.time() + secs
    while time.time() < end:
        l = s.readline().decode(errors="replace").strip()
        if l: yield l
with serial.Serial(port, 115200, timeout=0.5) as s:
    s.write(b"relay-identity\n")
    ready = False
    for l in lines(s, 12):
        if l.startswith("relay-"): print(l)
        if l.startswith("relay-device-id"): ready = True; break
    if not ready:
        s.write(b"relay-identity\n")
        for l in lines(s, 3):
            if l.startswith("relay-device-id"): print(l); ready = True; break
    if not ready: print("console not responding (no relay-device-id)"); sys.exit(3)
    time.sleep(0.3)
    s.write(f"relay-provision {blob}\n".encode())
    for l in lines(s, 8):
        if l.startswith("relay-provision"):
            print(l); sys.exit(0 if l.endswith(" 0") and " OK " in l else 1)
print("no relay-provision reply"); sys.exit(2)
