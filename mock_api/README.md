# Mock NeoBank API for SENTRA

This is a mock FastAPI application used to simulate a NeoBank environment with deliberate vulnerabilities (BFLA, BOLA, Mass Assignment, etc.) for SENTRA.

## Setup & Running

Install requirements:
```bash
pip install fastapi uvicorn pyjwt
```

Run the application:
```bash
uvicorn mock_api.main:app --host 0.0.0.0 --port 9000
```

## Features

- **Vulnerabilities**: Deliberately insecure endpoints.
- **In-memory data**: Resets on restart. Contains users, accounts, transactions, and cards.
- **Auth**: JWT based auth. Use `/api/v1/auth/login` to obtain a token.
- **Users**: 60 static users (`user_001` to `user_060`). Password for all users is `password`.
  - Customers: `user_001` to `user_045`
  - Support: `user_046` to `user_055`
  - Admin: `user_056` to `user_060`
