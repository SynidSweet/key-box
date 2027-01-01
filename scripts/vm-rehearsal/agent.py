"""vm-rehearsal: the root agent inside the guest. One JSON line {"cmd": ...} in, one JSON line {"rc", "out"} back, over a virtio port."""
import json
import subprocess

PORT = "/dev/virtio-ports/kbh"

with open(PORT, "rb", buffering=0) as requests, open(PORT, "wb", buffering=0) as replies:
    held = b""
    while True:
        chunk = requests.read(65536)
        if not chunk:
            raise SystemExit("the port closed")
        held += chunk
        while b"\n" in held:
            line, held = held.split(b"\n", 1)
            request = json.loads(line)
            done = subprocess.run(["/bin/sh", "-c", request["cmd"]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            reply = json.dumps({"id": request["id"], "rc": done.returncode, "out": done.stdout.decode("utf-8", "replace")}) + "\n"
            replies.write(reply.encode())
