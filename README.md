# Container Security & Runtime Threat Detection Lab

![Platform](https://img.shields.io/badge/Platform-Ubuntu_24.04_LTS-E95420?style=flat-square&logo=ubuntu)
![Container](https://img.shields.io/badge/Container-Docker_CE-2496ED?style=flat-square&logo=docker)
![Runtime IDS](https://img.shields.io/badge/Runtime_IDS-Falco_modern--bpf-00AEC7?style=flat-square&logo=falco)
![Network](https://img.shields.io/badge/Topology-Air--Gapped_Lab-red?style=flat-square)

> **Repository Scope:** Air-gapped container security range built on Ubuntu Server 24.04 LTS, Docker CE, and Falco (`modern-bpf`) for adversary simulations, container escape analysis, and kernel-level runtime threat detection.

---

## Overview & Engineering Objectives

This repository documents the end-to-end design, deployment, and offensive/defensive validation of an **air-gapped Container Security & Runtime Threat Detection Laboratory**. Built on isolated Ubuntu Server 24.04 LTS virtual machines within Oracle VirtualBox, the environment bridges **Red Team adversary emulation** with **Blue Team kernel-level telemetry analysis**.

Rather than relying on static image scanning alone, this lab focuses on **runtime behavioral detection**—capturing live system calls via **Falco (`modern-bpf`)** as container workloads are exploited, escalated, and escaped in real time.

### Core Capabilities & Workflow
* **Strict Air-Gap Isolation (`lab-setup/`):** Zero outbound internet access or default gateway on the target container host (`10.10.20.10/24`), managed exclusively via a dedicated SSH jump host (`10.10.20.20/24`).
* **Kernel-Space Telemetry (`modern-bpf`):** Real-time syscall instrumentation (`execve`, `openat`, `socket`) streaming structured JSON alerts mapped to the **MITRE ATT&CK** framework.
* **Adversary Simulations (`simulations/`):** Modular attack chains covering container misconfigurations (`docker.sock` exposure, privileged containers), web application RCE, and post-exploitation triage.
* **SOC Incident Response:** Forensic timeline reconstruction using `jq`, alert triage matrices, and actionable hardening/remediation controls for each scenario.

---  

## Laboratory Architecture

![Network Topology](lab-setup/assets/network-architecture.png)

---

## Threat Simulation & Incident Response Portfolio

Every attack conducted in this range is systematically documented through exploit chains, raw Falco eBPF telemetry, and mitigation controls:

```text
[ Adversary Action ] ──▶ [ Kernel Syscall Capture ] ──▶ [ Falco JSON Alert Triaged ] ──▶ [ Hardening & Mitigation ]
```

| ID | Incident / Attack Scenario | Threat Actor Profile | MITRE ATT&CK Tactic | Investigation Report |
| :---: | :--- | :--- | :--- | :---: |
| **`SIM-01`** | Container Escape via Exposed `docker.sock` | Privilege Escalation / Container Breakout | `T1611` (Escape to Host)<br>`T1003.008` (`/etc/shadow`) | [📄 View Incident Report](./simulations/SIM-01-docker-sock-escape/README.md) |
| **`SIM-02`** | Remote Code Execution (RCE) in Containerized Web App | Initial Access / Command Execution | `T1190` (Exploit Public-Facing App)<br>`T1059.004` (Unix Shell) | [📄 View Incident Report](./simulations/SIM-02-container-web-rce-reverse-shell/README.md)  |

---

## Laboratory Blueprint & Node Breakdown

Click any module link to jump into the technical build specifications, command runbooks, and verification procedures:

<details open>
<summary><b>🔷 Core Infrastructure & Security Nodes</b></summary>
<br>

* **[Module 01: Air-Gapped Network Architecture & Hypervisor Isolation](lab-setup/01-network-isolation-architecture/README.md)**
  * **Role:** Network Segmentation, SSH Jump Host (`10.10.20.20`), Air-Gap Enforcement (`10.10.20.0/24`).
  * **Highlights:** Two-stage offline provisioning workflow, VirtualBox internal bus (`intnet-lab02`) with zero outbound NAT/gateway, and administrative SSH pivot chain.

* **[Module 02: Docker Engine & Falco eBPF Runtime Sensor Provisioning](lab-setup/02-docker-falco-provisioning/README.md)**
  * **Role:** Container Runtime Host (`10.10.20.10`), Kernel-Space Syscall Sensor (`modern-bpf`), JSON Telemetry Pipeline.
  * **Highlights:** Structured `/var/log/falco/events.json` ingestion stream, pre-cached offline container images (`alpine:latest`, `python:3.11-slim`), and MITRE ATT&CK `T1555` baseline validation.

</details>

---

