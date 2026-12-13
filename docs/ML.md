# ML engine

**Task:** classify a honeypot session into `brute_force`, `port_scan`, `malware_drop`, `command_injection`, `suspicious_activity`.

**Features (14):** failed logins, distinct ports (windowed), payload URL present, download command, shell metacharacters,
protocol one-hots (telnet / ssh / http / mqtt), authentication event, command event, recon command, default-credential
match, command length.

**Models:** nearest-centroid and Gaussian Naive Bayes, both pure Python. `python -m app.ml_engine.train` runs a stratified
80/20 split, 5-fold CV on the training part, picks the model with the best CV macro-F1, evaluates on the held-out set and
stores accuracy / per-class precision-recall-F1 / confusion matrix inside the model JSON (shown in the UI).

**Novelty score:** distance to the predicted class centroid divided by that class's 95th-percentile training radius.
Above 1.6 the session is flagged `is_novel` — behaviour unlike the training data (a hook for zero-day triage).

**Data caveat:** labelled IoT honeypot data is scarce, so `dataset.py` generates samples from documented per-class
distributions with overlap and 3 % label noise. Expect ~88-90 % accuracy; do not read it as a production benchmark.
To move to real data, label sessions from the `events` table and replace `build_dataset()`.
