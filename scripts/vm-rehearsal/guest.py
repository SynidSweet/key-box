"""vm-rehearsal: sends one command to the guest's agent and prints its output; exits with the command's code."""
import json
import os
import socket
import sys

request_id = os.urandom(6).hex()
link = socket.socket(socket.AF_UNIX)
link.settimeout(float(os.environ.get("KBH_TIMEOUT", "300")))
link.connect("/work/agent.sock")
link.sendall((json.dumps({"id": request_id, "cmd": sys.argv[1]}) + "\n").encode())
held = b""
while True:
    while b"\n" not in held:
        chunk = link.recv(65536)
        if not chunk:
            sys.exit("guest.py: the agent's port closed")
        held += chunk
    line, held = held.split(b"\n", 1)
    reply = json.loads(line)
    if reply["id"] == request_id:  # an answer to an earlier, abandoned command is skipped
        sys.stdout.write(reply["out"])
        sys.exit(reply["rc"])
