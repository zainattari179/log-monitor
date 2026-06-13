import time
import re
from pathlib import Path
from collections import defaultdict

LOG_FILE    = "access.log"
ALERT_FILE  = "threats.txt"
TIME_WINDOW = 30
THRESHOLD   = 5

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) - \S+ \[.*?\] ".*?" (?P<status>\d{3})'
)

failed_attempts : dict[str, list[float]] = defaultdict(list)
alerted_ips     : set[str]               = set()


def write_alert(ip: str, count: int) -> None:
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    border    = "=" * 55

    alert = (
        f"\n{border}\n"
        f"  SECURITY ALERT\n"
        f"  Time             : {timestamp}\n"
        f"  Source IP        : {ip}\n"
        f"  Failed Attempts  : {count} in {TIME_WINDOW} seconds\n"
        f"  Action           : IP flagged in {ALERT_FILE}\n"
        f"{border}\n"
    )

    print(alert)

    with open(ALERT_FILE, "a") as f:
        f.write(alert)


def process_line(line: str) -> None:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return

    ip     = match.group("ip")
    status = match.group("status")

    if status != "401":
        return

    now = time.time()

    failed_attempts[ip] = [
        t for t in failed_attempts[ip]
        if now - t <= TIME_WINDOW
    ]
    failed_attempts[ip].append(now)

    count     = len(failed_attempts[ip])
    timestamp = time.strftime("%H:%M:%S")

    print(f"  {timestamp}  [FAILED]  {ip:<18}  attempt {count}/{THRESHOLD}")

    if count >= THRESHOLD and ip not in alerted_ips:
        write_alert(ip, count)
        alerted_ips.add(ip)
        failed_attempts[ip] = []


def monitor() -> None:
    print("=" * 55)
    print("  Automated Log Monitor & Alert System")
    print(f"  Watching : {LOG_FILE}")
    print(f"  Rule     : {THRESHOLD} failed logins within {TIME_WINDOW}s")
    print(f"  Alerts   : {ALERT_FILE}")
    print("  Stop     : Ctrl + C")
    print("=" * 55 + "\n")

    Path(LOG_FILE).touch(exist_ok=True)

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            process_line(line)


if __name__ == "__main__":
    try:
        monitor()
    except KeyboardInterrupt:
        print("\n\n  [*] Monitor stopped.\n")
    except FileNotFoundError:
        print(f"\n  [ERROR] '{LOG_FILE}' not found.")
        print("  [TIP]   Start log_generator.py first.\n")