import time
import random
from pathlib import Path

LOG_FILE = "access.log"

ATTACKER_IPS = [
    "192.168.1.50",
    "10.0.0.99",
    "172.16.254.1",
]

LEGITIMATE_IPS = [
    "192.168.1.10",
    "172.16.0.5",
    "8.8.8.8",
    "10.0.0.1",
]

ENDPOINTS = ["/login", "/admin", "/dashboard", "/api/auth"]
METHODS   = ["POST", "GET"]


def generate_entry(ip: str, status: int) -> str:
    timestamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000")
    method    = random.choice(METHODS)
    endpoint  = random.choice(ENDPOINTS)
    size      = random.randint(300, 900)
    return f'{ip} - - [{timestamp}] "{method} {endpoint} HTTP/1.1" {status} {size}\n'


def main() -> None:
    Path(LOG_FILE).touch(exist_ok=True)

    print("=" * 55)
    print("  Traffic Simulator — Log Generator")
    print(f"  Output  : {LOG_FILE}")
    print("  Stop    : Ctrl + C")
    print("=" * 55 + "\n")

    with open(LOG_FILE, "a") as f:
        while True:
            if random.random() < 0.35:
                ip     = random.choice(ATTACKER_IPS)
                status = 401
                label  = "[FAILED ]"
            else:
                ip     = random.choice(LEGITIMATE_IPS)
                status = 200
                label  = "[SUCCESS]"

            entry = generate_entry(ip, status)
            f.write(entry)
            f.flush()

            timestamp = time.strftime("%H:%M:%S")
            print(f"  {timestamp}  {label}  {ip:<18}  HTTP {status}")
            time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n  [*] Generator stopped.\n")