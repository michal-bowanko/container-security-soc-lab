# Module 02: Docker Engine & Falco eBPF Runtime Sensor Provisioning

![Docker](https://img.shields.io/badge/Runtime-Docker_Engine_CE-2496ED?style=flat-square&logo=docker)
![Falco](https://img.shields.io/badge/IDS-Falco_modern--bpf-00AEC7?style=flat-square&logo=falco)
![Telemetry](https://img.shields.io/badge/Telemetry-JSON_Event_Stream-yellow?style=flat-square)
![Status](https://img.shields.io/badge/Status-Verified-brightgreen?style=flat-square)

> **Document Scope:** Container runtime installation, kernel-level syscall instrumentation using Falco's `modern-bpf` driver, structured JSON telemetry pipeline configuration, and baseline MITRE ATT&CK detection validation.

---

## 1. Telemetry & Detection Architecture

Falco operates directly in kernel space via eBPF probes (`modern-bpf`), eliminating the need for external kernel modules while capturing real-time system calls (`open`, `execve`, `socket`, `ptrace`) across both the host OS and isolated Docker containers.

```text
                              +-------------------------------------------------------------------+
                              |                     container-soc-node (Ubuntu 24.04)             |
                              |                                                                   |
                              |  +---------------------------+     +---------------------------+  |
                              |  |   Docker Containers       |     |   Host User Space         |  |
                              |  |  (alpine / python-slim)   |     |  (sshd, systemd, bash)    |
                              |  +-------------+-------------+     +-------------+-------------+  |
                              |                |                                 |                |
                              |                +----------------+----------------+                |
                              |                                 | Syscalls (execve, openat, etc.) |
                              |                                 v                                 |
                              |  +-------------------------------------------------------------+  |
                              |  |              Linux Kernel (eBPF Ring Buffer)                |  |
                              |  |                 Falco modern-bpf Probe                      |  |
                              |  +------------------------------+------------------------------+  |
                              |                                 |                                 |
                              |                                 v                                 |
                              |  +-------------------------------------------------------------+  |
                              |  |         Falco Rules Engine (/etc/falco/falco_rules.yaml)    |  |
                              |  |     Output Pipeline -> /var/log/falco/events.json (JSON)    |  |
                              |  +-------------------------------------------------------------+  |
                              +-------------------------------------------------------------------+
```

---

## 2. Docker Engine Installation

Installed official Docker CE packages and `jq` for structured JSON log parsing:

```bash
# Install prerequisites and GPG keyring directory
sudo apt-get update && sudo apt-get install -y ca-certificates curl gnupg jq
sudo install -m 0755 -d /etc/apt/keyrings

# Add official Docker GPG key and APT repository
curl -fsSL [https://download.docker.com/linux/ubuntu/gpg](https://download.docker.com/linux/ubuntu/gpg) | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] [https://download.docker.com/linux/ubuntu](https://download.docker.com/linux/ubuntu) \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# Install Docker Engine and grant user socket permissions
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io
sudo usermod -aG docker $USER
```

### 2.1 Pre-Cached Local Base Images (Offline Preparation)
Prior to detaching the external NAT adapter (`enp0s3`) to enforce the air-gap boundary, lightweight container images required for adversary simulations were pulled into the local Docker daemon cache:

```bash
sudo docker pull alpine:latest
sudo docker pull python:3.11-slim
```

![Local Container Images Pre-Cached](docker-images-pull.png)

| Image Repository | Tag | Purpose in Laboratory |
| :--- | :---: | :--- |
| **`alpine`** | `latest` | Minimalist Linux image used for container escape (`docker.sock`) and privilege escalation simulations |
| **`python`** | `3.11-slim` | Base runtime environment for vulnerable web application RCE scenarios |

---

## 3. Falco Runtime Security Installation & Configuration

### 3.1 Package & eBPF Driver Setup
```bash
# Import Falco Security GPG key and repository
curl -fsSL [https://falco.org/repo/falcosecurity-packages.asc](https://falco.org/repo/falcosecurity-packages.asc) | sudo gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] [https://download.falco.org/packages/deb](https://download.falco.org/packages/deb) stable main" | sudo tee /etc/apt/sources.list.d/falco.list > /dev/null

# Non-interactive installation using modern-bpf engine
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive FALCO_FRONTEND=noninteractive apt-get install -y falco
```

### 3.2 Structured JSON Logging (`/etc/falco/config.d/lab-json.yaml`)
Configured a modular override file to stream alerts in machine-readable JSON format for SOC triage:

```yaml
json_output: true
json_include_output_property: true
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/events.json
```

Initialized log storage and enabled the systemd service:
```bash
sudo mkdir -p /var/log/falco
sudo systemctl enable --now falco-modern-bpf
```

---

## 4. Baseline Detection Validation

To verify end-to-end syscall capture from container namespace to JSON log output, an ephemeral Alpine container was spawned to read `/etc/shadow`:

```bash
sudo docker run --rm alpine sh -c "cat /etc/shadow > /dev/null"
sudo tail -n 1 /var/log/falco/events.json | jq .
```

![Falco Baseline JSON Alert](falco-baseline-alert.png)

### Captured Telemetry Evidence (`MITRE ATT&CK T1555`)
```json
{
  "hostname": "container-soc-node",
  "output": "13:17:10.263368735: Warning Sensitive file opened for reading by non-trusted program | file=/etc/shadow gparent=systemd ggparent=<NA> gggparent=<NA> evt_type=open user=root user_uid=0 user_loginuid=-1 process=cat proc_exepath=/bin/busybox parent=containerd-shim command=cat /etc/shadow terminal=0 container_id=433f7a5ef667 container_name=vibrant_beaver container_image_repository=alpine container_image_tag=latest",
  "priority": "Warning",
  "rule": "Read sensitive file untrusted",
  "source": "syscall",
  "tags": [
    "T1555",
    "container",
    "filesystem",
    "host",
    "maturity_stable",
    "mitre_credential_access"
  ],
  "time": "2026-11-29T13:17:10.263368735Z"
}
```

### Triage Breakdown
| Telemetry Field | Extracted Value | Security Significance |
| :--- | :--- | :--- |
| **`rule`** | `Read sensitive file untrusted` | Triggered by unauthorized read access to `/etc/shadow` |
| **`container.image.repository`** | `alpine` (`latest`) | Confirms full container context resolution from kernel syscall |
| **`proc.cmdline`** | `cat /etc/shadow` | Captures exact command executed inside the container namespace |
| **`tags`** | `T1555`, `mitre_credential_access` | Maps runtime behavior directly to MITRE ATT&CK framework |

---

## 🔗 Official References & Vendor Documentation

- [Docker Engine Installation on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Falco Official Documentation — modern-bpf Driver](https://falco.org/docs/getting-started/installation/)
- [Falco Default Ruleset & MITRE ATT&CK Tagging](https://falco.org/docs/rules/)
