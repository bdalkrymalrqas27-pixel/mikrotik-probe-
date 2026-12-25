# mikrotik-probe-
# mikrotik-probe

Small C++ + Python CLI for checking RouterOS management ports on authorized targets.

## Build & Run (Kali Linux)

```bash
make -C cpp
python3 py/auditor.py 192.168.88.1 --out router.json


---

### تشغيله بعد التنزيل من الهاتف على Kali Linux

```bash
cd ~/Downloads/mikrotik-probe
make -C cpp
python3 py/auditor.py 192.168.88.1
