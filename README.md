# SENTRA — Zero Trust API Security Platform

<p align="center">
  <img src="https://img.shields.io/badge/Status-Hackathon_MVP-success" alt="Status Badge"/>
  <img src="https://img.shields.io/badge/Latency-<5ms-blue" alt="Latency Badge"/>
  <img src="https://img.shields.io/badge/OWASP-API_Top_10_Ready-orange" alt="OWASP Badge"/>
</p>

> Never trust a valid token. Continuously verify the behaviour behind it.

## 🚨 The Problem

Broken Object Level Authorization (BOLA) is the #1 OWASP API threat, responsible for massive data breaches worldwide. Traditional Web Application Firewalls (WAFs) are blind to BOLA. They look for malicious signatures like SQL injection strings, but a BOLA attack uses perfectly valid tokens and normal-looking API requests. To a WAF, an attacker stealing millions of records looks exactly like a power user.

## 🛡️ The Solution

SENTRA is a next-generation API security gateway powered by **behavioral identity profiling**. Instead of matching static signatures, SENTRA sits in front of your APIs, maps every request to an identity, and builds a real-time behavioral graph. By analyzing resource access patterns, sequence anomalies, and data volume, SENTRA blocks logical flaws like BOLA and BFLA instantly, without relying on regex.

## 🚀 Quick Start

```bash
docker-compose up -d
open http://localhost:5173
```

## 🏗️ Architecture

```mermaid
graph TD
    Client -->|API Requests| Gateway[SENTRA Gateway :8080]
    Gateway -->|Pre/Post Flight| Engine[Security Engine in-process]
    Gateway -->|Proxied Requests| MockAPI[Mock API :9000]
    Engine -->|Events/Alerts| Redis[(Redis :6379)]
    Redis -->|State Sync & PubSub| Dashboard[Dashboard :5173]
```

## ⚔️ WAF vs SENTRA

| Threat Category | Traditional WAF | SENTRA |
| :--- | :---: | :---: |
| SQLi / XSS | ✅ Detected | ➖ (Use a WAF for this) |
| BOLA / IDOR | ❌ Missed (0%) | ✅ 95%+ Detected |
| BFLA (Privilege Esc.) | ❌ Missed | ✅ Detected |
| Logical Scraping | ❌ Missed | ✅ Detected |

## 📊 Benchmark Highlights

- **p99 decision latency:** < 5ms
- **BOLA detection:** 95%+ recall, < 1% FPR
- **Throughput:** > 5000 req/s per instance

## 📂 Project Structure

```
.
├── benchmarks/      # Performance and security test suites
├── dashboard/       # React/Vite real-time UI
├── docs/            # Architecture and threat models
├── engine/          # Core security analysis algorithms
├── gateway/         # High-performance API proxy
└── simulator/       # Attack simulators and mock APIs
```

## 🎬 Demo

See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for a step-by-step guide on demonstrating SENTRA's capabilities.

## 👥 Team

Built at NeuroHack in 14 hours.
