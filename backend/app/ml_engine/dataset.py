
# dataset.py

import csv
from collections import Counter
from pathlib import Path


FEATURE_COLUMNS = [
    "failed_logins",
    "unique_ports",
    "has_payload_url",
    "has_download_command",
    "has_shell_injection",
    "is_telnet",
    "is_ssh",
    "is_authentication",
    "is_command_event"
]

ATTACK_TYPES = [
    "brute_force",
    "port_scan",
    "malware_drop",
    "command_injection",
    "suspicious_activity"
]


def build_dataset() -> list[list[int | str]]:
    rows = []

    # Synthetic brute-force examples
    for i in range(40):
        rows.append([
            5 + (i % 25),
            1 + (i % 3),
            0, 0, 0,
            i % 2, 1 - (i % 2),
            1, 0,
            "brute_force"
        ])

    # Synthetic port-scan examples
    for i in range(40):
        rows.append([
            i % 3,
            8 + (i % 20),
            0, 0, 0,
            0, 0, 0, 0,
            "port_scan"
        ])

    # Synthetic malware-download examples
    for i in range(40):
        rows.append([
            i % 3,
            1 + (i % 4),
            1,
            1,
            0,
            0, 0, 0, 1,
            "malware_drop"
        ])

    # Synthetic command-injection examples
    for i in range(40):
        rows.append([
            i % 3,
            1 + (i % 3),
            0,
            0,
            1,
            0, 0, 0, 1,
            "command_injection"
        ])

    # Synthetic suspicious-activity examples
    for i in range(40):
        rows.append([
            i % 4,
            1 + (i % 4),
            0,
            0,
            0,
            i % 2,
            1 - (i % 2),
            i % 2,
            0,
            "suspicious_activity"
        ])

    return rows


if __name__ == "__main__":
    dataset = build_dataset()

    output_path = Path(__file__).resolve().parents[2] / "datasets"
    output_path.mkdir(parents=True, exist_ok=True)

    csv_path = output_path / "training_data.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(FEATURE_COLUMNS + ["attack_type"])
        writer.writerows(dataset)

    print("Synthetic training dataset created!")
    print("Saved at:", csv_path)
    print("\nAttack category counts:")
    for attack_type, count in sorted(Counter(row[-1] for row in dataset).items()):
        print(f"{attack_type}: {count}")
