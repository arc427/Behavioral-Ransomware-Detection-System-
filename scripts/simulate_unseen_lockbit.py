"""
Zero-Day Ransomware Simulator (Unseen Family: LockBit)
Generates purely synthetic behavioral telemetry modeling a LockBit infection 
and streams it live to the dashboard API. 

This family was NOT in the training dataset.
"""

import argparse
import os
import sys
import time
from datetime import datetime, timezone
import requests

API_URL = "http://127.0.0.1:5000/api/score/live"


def _base_features() -> dict:
    return {
        'event_count': 0, 'unique_images': 1, 'unique_files': 0, 'unique_extensions': 0,
        'unique_destination_ips': 0, 'suspicious_path_count': 0, 'file_activity_count': 0,
        'registry_activity_count': 0, 'network_activity_count': 0, 'event_1_count': 0,
        'event_3_count': 0, 'event_7_count': 0, 'event_11_count': 0, 'event_12_count': 0,
        'event_13_count': 0, 'event_23_count': 0, 'event_26_count': 0
    }


def generate_lockbit_trace():
    """Generates 30 synthetic windows (2.5 minutes of telemetry) mimicking LockBit."""
    trace = []

    # Window 1-2: Initial payload execution and discovery (Quiet)
    for _ in range(2):
        f = _base_features()
        f['event_count'] = 4
        f['event_1_count'] = 1  # Process creations
        trace.append(f)

    # Window 3: Shadow copy deletion (vssadmin.exe / wmic.exe)
    f = _base_features()
    f['event_count'] = 12
    f['event_1_count'] = 2
    f['registry_activity_count'] = 2
    f['event_13_count'] = 2
    f['suspicious_path_count'] = 1
    trace.append(f)

    # Window 4-5: Service stopping (net stop / sc stop)
    for _ in range(2):
        f = _base_features()
        f['event_count'] = 25
        f['event_1_count'] = 10
        trace.append(f)

    # Window 6-30: Massive file encryption phase (Renaming/Overwriting)
    # LockBit encrypts incredibly fast and drops a .lockbit extension.
    for i in range(25):
        f = _base_features()
        f['event_count'] = 6 + (i % 3)
        f['file_activity_count'] = 4 + (i % 3)
        f['unique_files'] = 4
        f['unique_extensions'] = 2  # The original extension + .lockbit
        f['event_11_count'] = 2   # File creations (ransom notes + encrypted files)
        f['event_23_count'] = 2   # File deletions (removing the original unencrypted files)
        trace.append(f)

    return trace


def generate_gradual_lockbit_trace() -> list[dict]:
    """Generate a 25-step escalating trace scored natively by the two-stage pipeline:
    Baseline (~0.00) -> Low anomaly (~0.32 -> ~0.40) -> Warning (~0.80) -> Containment (>=0.85).
    """
    steps: list[dict] = []

    def _entry(process_key: str, technique_id: str, scenario: str, label: int, features: dict) -> dict:
        return {
            "computer": "BRDS-DEMO-VICTIM",
            "process_key": process_key,
            "technique_id": technique_id,
            "scenario": scenario,
            "label": label,
            "features": features,
        }

    # Phase 1 (6 windows): Normal steady-state baseline activity (~0.00 risk)
    for idx in range(6):
        f = _base_features()
        f.update({
            "event_count": 3 + (idx % 2),
            "unique_files": 1,
            "file_activity_count": 1,
            "event_11_count": 1,
        })
        steps.append(_entry(f"svchost.exe:{4100 + idx}", "benign", "gradual-demo", 0, f))

    # Phase 2 (3 windows): Registry & DLL reconnaissance (~0.32 risk)
    for idx in range(3):
        f = _base_features()
        f.update({
            "event_count": 6,
            "unique_files": 1,
            "unique_extensions": 1,
            "file_activity_count": 1,
            "registry_activity_count": 2,
            "event_7_count": 3,
            "event_11_count": 1,
            "event_12_count": 2,
        })
        steps.append(_entry(f"LB3_probe_{idx}.exe:{1400 + idx}", "T1082", "gradual-lockbit", 1, f))

    # Phase 3 (3 windows): Subprocess spawn & network enumeration (~0.40 risk)
    for idx in range(3):
        f = _base_features()
        f.update({
            "event_count": 6,
            "unique_files": 1,
            "unique_extensions": 1,
            "unique_destination_ips": 1,
            "file_activity_count": 1,
            "network_activity_count": 1,
            "event_1_count": 2,
            "event_3_count": 1,
            "event_7_count": 2,
            "event_11_count": 1,
        })
        steps.append(_entry(f"LB3_recon_{idx}.exe:{1410 + idx}", "T1046", "gradual-lockbit", 1, f))

    # Phase 4 (3 windows): C2 beacon & pre-encryption warning stage (~0.80 risk > 0.60 Warning)
    for idx in range(3):
        f = _base_features()
        f.update({
            "event_count": 5,
            "unique_destination_ips": 2,
            "registry_activity_count": 1,
            "network_activity_count": 2,
            "event_1_count": 1,
            "event_3_count": 2,
            "event_7_count": 1,
            "event_12_count": 1,
        })
        steps.append(_entry(f"LB3_stage_{idx}.exe:{1420 + idx}", "T1490", "gradual-lockbit", 1, f))

    # Phase 5 (10 windows): Active LockBit encryption phase (>0.85 Containment alert)
    full_trace = generate_lockbit_trace()
    for features in [full_trace[0], full_trace[2], full_trace[3], *full_trace[5:12]]:
        steps.append(_entry("LB3_decryptor.exe:1337", "synthetic_lockbit", "lockbit", 1, features))

    return steps


def main():
    parser = argparse.ArgumentParser(description="Stream synthetic LockBit behavioral telemetry.")
    parser.add_argument(
        "--gradual",
        action="store_true",
        help="Start from benign baseline (0.00), ramp through warning (~0.32 -> ~0.80), then trigger >=0.85 alerts.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Seconds to sleep between streamed windows (default: 1.0).",
    )
    args = parser.parse_args()

    api_key = os.environ.get("BRDS_API_KEY")
    if not api_key:
        print("[!] ERROR: BRDS_API_KEY environment variable is missing.")
        print("    Authentication is required. Run:")
        print("    $env:BRDS_API_KEY=\"<your-key>\"; python scripts/simulate_unseen_lockbit.py")
        sys.exit(1)
    headers = {
        "Content-Type": "application/json",
        "X-BRDS-API-Key": api_key,
    }

    if args.gradual:
        print("[*] Generating gradual escalation trace for unseen family: LockBit")
        windows = generate_gradual_lockbit_trace()
    else:
        print("[*] Generating synthetic zero-day trace for unseen family: LockBit")
        windows = [
            {
                "computer": "BRDS-DEMO-VICTIM",
                "process_key": "LB3_decryptor.exe:1337",
                "technique_id": "synthetic_lockbit",
                "scenario": "lockbit",
                "label": 1,
                "features": feat,
            }
            for feat in generate_lockbit_trace()
        ]

    print(f"[*] Beginning live simulation. Sending {len(windows)} windows to {API_URL} every {args.delay:.1f}s...")
    print("[*] Open your dashboard at http://127.0.0.1:5000/ to watch the zero-day attack.\n")

    for idx, item in enumerate(windows, 1):
        current_time = datetime.now(timezone.utc).isoformat()
        payload = {
            "computer": item["computer"],
            "process_key": item["process_key"],
            "window_start": current_time,
            "label": item["label"],
            "technique_id": item["technique_id"],
            "scenario": item["scenario"],
            "source": "synthetic-zero-day",
            "features": item["features"],
        }

        try:
            resp = requests.post(API_URL, json=payload, headers=headers)
            if resp.status_code == 200:
                result = resp.json()
                score = result.get("risk_score", 0.0)
                alert = "[ALERT CREATED]" if result.get("alert_created") else ""
                print(f"[{idx}/{len(windows)}] {item['process_key']} -> Risk Score: {score:.4f} {alert}")
            else:
                print(f"[!] HTTP {resp.status_code}: {resp.text}")
        except requests.exceptions.RequestException as e:
            print(f"[!] Connection failed: {e}. Is the backend running?")

        time.sleep(args.delay)

    print("\n[*] Simulation complete.")

if __name__ == "__main__":
    main()
