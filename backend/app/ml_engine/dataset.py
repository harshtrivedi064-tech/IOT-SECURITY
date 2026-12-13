"""Synthetic-but-realistic IoT honeypot training data.

Real labelled honeypot data is scarce, so the generator below models how each
attack family actually looks on an exposed IoT device (Mirai-style brute force,
horizontal port sweeps, BusyBox dropper chains, HTTP command injection, recon).
Distributions deliberately overlap and ~3% of labels are noisy so evaluation
metrics are honest instead of a trivial 100%.
"""

from __future__ import annotations

import csv
import random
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
    "is_command_event",
    "is_http",
    "is_mqtt",
    "has_recon_command",
    "default_credential",
    "command_length",
]

ATTACK_TYPES = [
    "brute_force",
    "port_scan",
    "malware_drop",
    "command_injection",
    "suspicious_activity",
]

SAMPLES_PER_CLASS = 160
LABEL_NOISE = 0.03
SEED = 1337


def _proto(rng: random.Random, weights: tuple[float, float, float, float]) -> tuple[int, int, int, int]:
    """Return one-hot (telnet, ssh, http, mqtt) or all zeros for raw TCP."""
    choice = rng.choices(["telnet", "ssh", "http", "mqtt", "tcp"], weights=[*weights, 0.05])[0]
    return (
        int(choice == "telnet"),
        int(choice == "ssh"),
        int(choice == "http"),
        int(choice == "mqtt"),
    )


def _row(failed, ports, url, dl, inj, proto, auth, cmd, recon, cred, cmd_len, label):
    telnet, ssh, http, mqtt = proto
    return [failed, ports, url, dl, inj, telnet, ssh, auth, cmd, http, mqtt, recon, cred, cmd_len, label]


def build_dataset(seed: int = SEED) -> list[list[int | str]]:
    rng = random.Random(seed)
    rows: list[list[int | str]] = []

    for _ in range(SAMPLES_PER_CLASS):  # credential spraying
        rows.append(_row(
            rng.randint(3, 70), rng.choice([1, 1, 1, 2, 3]), 0, 0, 0,
            _proto(rng, (0.55, 0.30, 0.05, 0.10)), 1, 0, 0,
            int(rng.random() < 0.75), 0, "brute_force"))

    for _ in range(SAMPLES_PER_CLASS):  # horizontal / vertical sweeps
        rows.append(_row(
            rng.choice([0, 0, 0, 1, 2]), rng.randint(5, 64), 0, 0, 0,
            _proto(rng, (0.15, 0.15, 0.10, 0.05)), int(rng.random() < 0.1), 0, 0,
            0, 0, "port_scan"))

    for _ in range(SAMPLES_PER_CLASS):  # BusyBox dropper (wget/tftp + chmod + exec)
        rows.append(_row(
            rng.choice([0, 1, 1, 2, 3]), rng.choice([1, 1, 2, 3]),
            int(rng.random() < 0.85), 1, int(rng.random() < 0.55),
            _proto(rng, (0.55, 0.20, 0.20, 0.0)), 0, 1, int(rng.random() < 0.25),
            int(rng.random() < 0.45), rng.randint(45, 220), "malware_drop"))

    for _ in range(SAMPLES_PER_CLASS):  # RCE through chained shell metacharacters
        rows.append(_row(
            rng.choice([0, 0, 1, 2]), rng.choice([1, 1, 2]),
            int(rng.random() < 0.12), int(rng.random() < 0.18), 1,
            _proto(rng, (0.25, 0.15, 0.55, 0.0)), 0, 1, int(rng.random() < 0.15),
            int(rng.random() < 0.2), rng.randint(12, 120), "command_injection"))

    for _ in range(SAMPLES_PER_CLASS):  # fingerprinting / low-and-slow recon
        proto = _proto(rng, (0.20, 0.15, 0.30, 0.30))
        is_cmd = int(rng.random() < 0.55)
        rows.append(_row(
            rng.choice([0, 0, 1, 2, 3]), rng.choice([1, 1, 2, 3, 4]), 0, 0, 0,
            proto, int(rng.random() < 0.3), is_cmd, int(is_cmd and rng.random() < 0.8),
            int(rng.random() < 0.15), rng.randint(3, 40) if is_cmd else 0,
            "suspicious_activity"))

    for row in rows:  # realistic label noise
        if rng.random() < LABEL_NOISE:
            row[-1] = rng.choice([a for a in ATTACK_TYPES if a != row[-1]])

    rng.shuffle(rows)
    return rows


def write_csv(path: Path | None = None) -> Path:
    target = path or Path(__file__).resolve().parents[2] / "datasets" / "training_data.csv"
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(FEATURE_COLUMNS + ["attack_type"])
        writer.writerows(build_dataset())
    return target


if __name__ == "__main__":
    out = write_csv()
    print("Synthetic training dataset created:", out)
    for attack, count in sorted(Counter(r[-1] for r in build_dataset()).items()):
        print(f"  {attack}: {count}")
