import os
import time
from config import LOG_FILE_PATH
from database import insert_log_to_db, init_db
from services.log_parser import parse_line


def follow_log_file():
    init_db()

    while not os.path.exists(LOG_FILE_PATH):
        print(f"[Warning] File {LOG_FILE_PATH} does not exist yet. Waiting...", flush=True)
        time.sleep(2)

    try:
        file = open(LOG_FILE_PATH, "r", encoding="utf-8", errors="ignore")
        file.seek(0, os.SEEK_END)
        print(f"[INFO] Started tailing log file: {LOG_FILE_PATH}", flush=True)
        print("[INFO] ModSecurity-Only Tailer Ready", flush=True)
    except Exception as e:
        print(f"[Error] Cannot open log file: {e}", flush=True)
        return

    while True:
        try:
            if not os.path.exists(LOG_FILE_PATH):
                time.sleep(1)
                continue

            current_pos = file.tell()
            if os.path.getsize(LOG_FILE_PATH) < current_pos:
                print("[INFO] Log file truncated/rotated! Re-opening...", flush=True)
                file.close()
                file = open(LOG_FILE_PATH, "r", encoding="utf-8", errors="ignore")
                continue

            line = file.readline()
            if not line:
                time.sleep(0.3)
                continue

            parsed_data = parse_line(line)
            if not parsed_data:
                continue

            start_time = time.time()
            modsec_label = parsed_data.get("attack_type", "000 - Normal")
            status_code = parsed_data.get("status_code", 200)
            is_modsec_clean = (modsec_label in ("Normal", "000 - Normal")) and (status_code != 403)

            if is_modsec_clean:
                final_action = "ALLOW"
                blocked_by = "None"
            else:
                final_action = "BLOCK"
                blocked_by = "ModSecurity Rules"

            latency_ms = round((time.time() - start_time) * 1000, 2)
            parsed_data["ai_attack_type"] = "Disabled (ModSec Only)"
            parsed_data["final_action"] = final_action
            parsed_data["blocked_by"] = blocked_by
            parsed_data["latency_ms"] = latency_ms

            insert_log_to_db(parsed_data)

            print(
                f"[WAF Alert] IP: {parsed_data.get('client_ip')} "
                f"| ModSec: {modsec_label} "
                f"| Action: {final_action} ({blocked_by}) "
                f"| Latency: {latency_ms}ms",
                flush=True
            )

        except Exception as e:
            print(f"[Error in tailer] {e}", flush=True)
            time.sleep(1)


if __name__ == "__main__":
    follow_log_file()
