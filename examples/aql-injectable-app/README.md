# AQL Injection Vulnerable Application

An intentionally vulnerable application demonstrating multiple ArangoDB AQL injection attack techniques. Mainly implemented to demonstrate `aqlmap` capabilities, but also for security research, manual testing, and educational purposes. 

## Overview

This application implements several FastAPI APIs affected by intentional AQL injection vulnerabilities. The vulnerabilities are implemented using different injection points, parameter encodings, and error handling mechanisms to showcase various exploitation techniques and real-world scenarios.

### API Summary

The following table shows all supported APIs and how they can be exploited using the most suitable technique and what are their input and output encodings, respectively.

| Endpoint                | Technique   | Input encoding | Output encoding |
|-------------------------|-------------|----------------|-----------------|
| `POST /auth/login`      | Error-based | JSON           | JSON / Plain    |
| `GET /users/role`       | Reflected   | URL-encoded    | JSON / HTML     |
| `GET /users/is_admin`   | Blind       | URL-encoded    | JSON            |
| `GET /users/time_based` | Time-based  | URL-encoded    | None            |
| `GET /telemetry`        | Error-based | URL-encoded    | None            |

The default FastAPI Swagger UI is also available: `http://localhost:8000/docs`

## Setup and Execution

### Prerequisites

- Python 3.8+ (older versions might be also supported)
- ArangoDB running on `http://localhost:8529` (see `config.py`). For example:

```bash
docker pull arangodb
docker run -e ARANGO_ROOT_PASSWORD=arangodb -p 8529:8529 --name arango -d arangodb
```

### Usage

1. **Install dependencies**

```bash
pip install -r requirements.txt
```

2. **Start the server**:

```bash
python main.py
```

The service will be available at `http://localhost:8000`
