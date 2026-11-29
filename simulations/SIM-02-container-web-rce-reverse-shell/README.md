# SIM-02: Containerized Web Application RCE & Outbound Reverse Shell (Draft Notes)

> **Status:** Work in progress / Lab preparation notes

## Scenario Overview
* **Target:** Lightweight Python web app (`python:3.11-slim`) running on `container-soc-node` (`10.10.20.10:8080`) with an OS command injection flaw (e.g., an unsanitized `ping` or network diagnostic endpoint).
* **Attacker:** `attacker-client` (`10.10.20.20`) sending crafted HTTP requests over the air-gapped internal network (`intnet-lab02`).
* **Goal:** Exploit the web app to get RCE inside the container, pop an outbound reverse shell back to `10.10.20.20`, and capture the whole kill chain in Falco eBPF logs.

## Planned Attack Flow
1. Start a vulnerable HTTP server inside a container on `10.10.20.10`.
2. Start a Netcat listener (`nc -lvnp 4444`) on `attacker-client` (`10.10.20.20`).
3. Trigger command injection via `curl` to spawn a Python/bash reverse shell from the container to `10.10.20.20:4444`.
4. Run basic post-exploitation recon inside the container (`id`, `uname -a`, `env`, `/etc/passwd`).

## What We Want to Observe in Falco (Blue Team)
* Process lineage anomaly: `python3` (web server) spawning `sh` / `bash` (`T1190` -> `T1059.004`).
* Outbound network socket (`connect` syscall) initiated from a container process to an external lab IP (`10.10.20.20:4444`).
* Check default Falco rules vs. potential blind spots for outbound reverse shells in Python, and write a custom rule if needed.
