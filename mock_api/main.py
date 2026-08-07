import asyncio
import os
import time
import random
import uuid
import datetime
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, Depends, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import jwt

# Seed RNG for deterministic generation
_rng = random.Random(42)

app = FastAPI(title="NeoBank Mock API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Must match the gateway's SENTRA_JWT_SECRET -- falls back to the same demo default
# so nothing breaks if unset.
JWT_SECRET = os.environ.get("SENTRA_JWT_SECRET", "sentra-demo-secret-key-2024")
JWT_ALGORITHM = "HS256"

# -- DATA GENERATION --
users = {}
accounts = {}
transactions = {}
cards = {}
payments = {}

def generate_data():
    global users, accounts, transactions, cards, payments

    # Generate Users
    for i in range(1, 61):
        uid = f"user_{i:03d}"
        if i <= 45:
            roles = ["customer"]
            tenant = "tenant_a" if i <= 30 else "tenant_b"
        elif i <= 55:
            roles = ["support"]
            tenant = "tenant_a" if i <= 40 else "tenant_b"
        else:
            roles = ["admin"]
            tenant = "tenant_a"

        users[uid] = {
            "id": uid,
            "username": uid,
            "email": f"{uid}@demo.neobank.com",
            "roles": roles,
            "tenant": tenant,
            "created_at": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=_rng.randint(100, 365))).isoformat(),
            "last_login": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=_rng.randint(0, 10))).isoformat()
        }

    # Generate Accounts
    account_id_counter = 1000
    for uid, udata in users.items():
        if "customer" in udata["roles"]:
            num_accounts = _rng.randint(1, 5)
            for _ in range(num_accounts):
                aid = str(account_id_counter)
                accounts[aid] = {
                    "id": aid,
                    "user_id": uid,
                    "tenant": udata["tenant"],
                    "type": _rng.choice(["checking", "savings"]),
                    "balance": round(_rng.uniform(100.0, 50000.0), 2),
                    "currency": "USD",
                    "created_at": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=_rng.randint(90, 365))).isoformat()
                }
                account_id_counter += 1
                transactions[aid] = []
                if account_id_counter >= 1200:
                    break

    # Generate Transactions
    merchants = ["Amazon", "Walmart", "Target", "Starbucks", "Uber", "Netflix", "Spotify", "Steam", "Apple", "Google"]
    tx_id_counter = 100000
    for aid, adata in accounts.items():
        num_tx = _rng.randint(10, 50)
        bal = adata["balance"]
        for _ in range(num_tx):
            tx_type = _rng.choice(["debit", "credit"])
            amt = round(_rng.uniform(5.0, 1000.0), 2)
            if tx_type == "debit":
                bal -= amt
            else:
                bal += amt

            tx = {
                "id": str(tx_id_counter),
                "account_id": aid,
                "type": tx_type,
                "amount": amt,
                "currency": "USD",
                "description": f"POS Transaction - {_rng.choice(merchants)}",
                "timestamp": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=_rng.randint(1, 90))).isoformat(),
                "balance_after": round(bal, 2),
                "merchant": _rng.choice(merchants)
            }
            transactions[aid].append(tx)
            tx_id_counter += 1

        transactions[aid].sort(key=lambda x: x["timestamp"], reverse=True)
        adata["balance"] = round(bal, 2)

    # Generate Cards
    card_id_counter = 5000
    for aid, adata in accounts.items():
        num_cards = _rng.randint(0, 2)
        for _ in range(num_cards):
            cid = str(card_id_counter)
            cards[cid] = {
                "id": cid,
                "account_id": aid,
                "card_number": f"****{_rng.randint(1000, 9999)}",
                "type": _rng.choice(["debit", "credit"]),
                "expiry": f"{_rng.randint(1, 12):02d}/{_rng.randint(25, 30)}",
                "status": _rng.choice(["active", "active", "active", "frozen"])
            }
            card_id_counter += 1

generate_data()

# -- MIDDLEWARE --
@app.middleware("http")
async def add_artificial_latency(request: Request, call_next):
    # sleep between 2ms to 15ms
    await asyncio.sleep(_rng.uniform(0.002, 0.015))
    response = await call_next(request)
    return response

# -- DEPENDENCIES --
def get_current_user(request: Request):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
        
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")

def require_admin(user: dict = Depends(get_current_user)):
    if "admin" not in user.get("roles", []):
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required")
    return user

# -- MODELS --
class LoginRequest(BaseModel):
    username: str
    password: str

class PaymentRequest(BaseModel):
    from_account: str
    to_account: str
    amount: float

class RoleUpdateRequest(BaseModel):
    role: Optional[str] = None
    roles: Optional[List[str]] = None

# -- ROUTES --
@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/api/v1/auth/login")
def login(req: LoginRequest):
    # Passwords for demo are all "password"
    if req.password != "password":
        raise HTTPException(status_code=401, detail="Invalid credentials")
        
    user = users.get(req.username)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
        
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": user["id"],
        "roles": user["roles"],
        "scopes": ["read", "write"] if "admin" in user["roles"] else ["read"],
        "tenant": user["tenant"],
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(hours=1)).timestamp())
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return {"token": token, "access_token": token, "token_type": "bearer"}

@app.get("/api/v1/accounts")
def list_accounts(limit: int = 100, offset: int = 0, user: dict = Depends(get_current_user)):
    # Vulnerability: No tenant filtering, lists all accounts
    acc_list = list(accounts.values())
    paginated = acc_list[offset:offset+limit]
    return {
        "data": paginated,
        "total": len(acc_list),
        "limit": limit,
        "offset": offset
    }

@app.get("/api/v1/accounts/{account_id}")
def get_account(account_id: str, user: dict = Depends(get_current_user)):
    # Vulnerability: No ownership check
    if account_id not in accounts:
        raise HTTPException(status_code=404, detail="Account not found")
    return accounts[account_id]

@app.get("/api/v1/accounts/{account_id}/transactions")
def list_transactions(account_id: str, limit: int = 50, offset: int = 0, user: dict = Depends(get_current_user)):
    # Vulnerability: No ownership check
    if account_id not in accounts:
        raise HTTPException(status_code=404, detail="Account not found")
        
    txs = transactions.get(account_id, [])
    paginated = txs[offset:offset+limit]
    
    return {
        "data": paginated,
        "total": len(txs),
        "limit": limit,
        "offset": offset
    }

@app.get("/api/v1/users/{user_id}/profile")
def get_profile(user_id: str, user: dict = Depends(get_current_user)):
    if user_id not in users:
        raise HTTPException(status_code=404, detail="User not found")
    return users[user_id]

@app.patch("/api/v1/users/{user_id}/profile")
async def update_profile(user_id: str, request: Request, user: dict = Depends(get_current_user)):
    if user_id not in users:
        raise HTTPException(status_code=404, detail="User not found")
        
    body = await request.json()
    # Mass assignment vulnerability
    for k, v in body.items():
        users[user_id][k] = v
        
    return users[user_id]

@app.post("/api/v1/payments")
def create_payment(req: PaymentRequest, user: dict = Depends(get_current_user)):
    pid = str(uuid.uuid4())
    payments[pid] = {
        "id": pid,
        "from_account": req.from_account,
        "to_account": req.to_account,
        "amount": req.amount,
        "status": "processed",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }
    return payments[pid]

@app.get("/api/v1/payments/{payment_id}")
def get_payment(payment_id: str, user: dict = Depends(get_current_user)):
    if payment_id not in payments:
        raise HTTPException(status_code=404, detail="Payment not found")
    return payments[payment_id]

@app.get("/api/v1/cards/{card_id}")
def get_card(card_id: str, user: dict = Depends(get_current_user)):
    if card_id not in cards:
        raise HTTPException(status_code=404, detail="Card not found")
    return cards[card_id]

@app.get("/api/v1/admin/users")
def admin_list_users(user: dict = Depends(require_admin)):
    usr_list = list(users.values())
    return {
        "data": usr_list,
        "total": len(usr_list),
        "limit": len(usr_list),
        "offset": 0
    }

@app.post("/api/v1/admin/users/{user_id}/role")
def admin_update_role(user_id: str, req: RoleUpdateRequest, user: dict = Depends(require_admin)):
    if user_id not in users:
        raise HTTPException(status_code=404, detail="User not found")
    if req.roles:
        users[user_id]["roles"] = req.roles
    elif req.role:
        users[user_id]["roles"] = [req.role]
    return users[user_id]
