# XMonitor – Installation (Development / Local)

This document explains how to run XMonitor / IronCore Cloud on a local machine for development or testing.

## 1. Prerequisites
- Linux, macOS, or Windows (WSL recommended on Windows)
- Python 3.10 or newer
- Git
- Redis server
- MySQL or MariaDB (optional, SQLite works out of the box)
- `vnstat` installed on each monitored non-ESXi agent server

## 2. Clone the repository
```bash
git clone https://github.com/Unknown-sir/X-monitoring.git
cd X-monitoring
```

## 3. Create and activate a virtual environment
```bash
python -m venv .venv
source .venv/bin/activate # Windows: .venv\Scripts\activate
```

## 4. Install Python dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

## 5. Environment and config
```bash
cp .env.example .env
cp config.example.json config.json
```

Edit `.env` and fill in `SECRET_KEY`, `OWNER_USERNAME`, `OWNER_INITIAL_PASSWORD`, Telegram token/proxy, and optional `DB_URL`.

## 6. Run the web app
```bash
python app.py
```

Open `http://localhost:5000`.

## 7. Run tests
```bash
python -m unittest discover -s tests -v
```
