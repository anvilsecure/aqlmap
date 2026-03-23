import html
import bcrypt
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Depends, Query, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from arango.client import ArangoClient
from config import *
from db_setup import init_db

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

# Initialize FastAPI application with lifespan
app = FastAPI(lifespan=lifespan)

client = ArangoClient(DB_HOST)
db = client.db(DB_NAME, DB_USERNAME, DB_PASSWORD)

# Request models
class Login(BaseModel):
    source: str
    username: str
    password: str

class User(BaseModel):
    source: str
    username: str


@app.post("/auth/login")
def login(login_input: Login):
    """Error-based AQL injection vulnerability.
    Vulnerable to injection via 'source' (collection name) and 'username' parameters.
    Returns verbose errors."""
    try:
        # Intentionally vulnerable: unparameterized string interpolation in AQL query
        cursor = db.aql.execute(f"""FOR u IN {login_input.source} 
                                    FILTER u.username == '{login_input.username}' RETURN u""")

        user_list = list(cursor)
        if not user_list:
            return Response(content='{"detail": "Invalid username or password"}', status_code=401, media_type="application/json")

        user = user_list[0]

        if not bcrypt.checkpw(login_input.password.encode(), user["password"].encode()):
            return Response(content='{"detail": "Invalid username or password"}', status_code=401, media_type="application/json")

        return {
            "authenticated": True,
            "username": user["username"],
            "role": user["role"]
        }
    
    except Exception as ex:
        return Response(content=str(ex), status_code=401, media_type="text/plain")


@app.get("/users/role")
def get_user_role(user_input: User = Depends(), as_html: bool = Query(False)):
    """Vulnerable to reflected AQL injection with optional HTML output (by default, JSON).
    Vulnerable via 'source' and 'username' parameters. Set 'as_html' to return HTML-encoded responses.
    No verbose errors returned."""
    try:
        # Intentionally vulnerable: unparameterized string interpolation in AQL query
        cursor = db.aql.execute(f"""FOR u IN {user_input.source} 
                                    FILTER u.username == '{user_input.username}' RETURN u.role""")

        user_role = next(cursor)
        if not user_role:
            raise HTTPException(400, "Unknown user")

        if as_html:
            escaped_role = html.escape(str(user_role))
            return HTMLResponse(content=f"<html><body>Role: {escaped_role}</body></html>")
        else:
            return {"role": user_role}
    
    except Exception:
        raise HTTPException(400, "Unknown user")


@app.get("/users/is_admin")
def is_user_admin(user_input: User = Depends()):
    """Vulnerable to blind (boolean-based) AQL injection.
    Calls get_user_role() internally, inheriting its injection vulnerability.
    Boolean response only. No verbose errors or reflected contents."""
    user_role = str(get_user_role(user_input))
    return {"is_admin": "admin" in user_role}


@app.get("/users/time_based")
def time_based(user_input: User = Depends()):
    """Vulnerable to time-based AQL injection.
    Calls get_user_role(), ignoring the result and always returning the same response.
    Attackers can infer query results by measuring response delays injecting the SLEEP() function."""
    try:
        get_user_role(user_input)
    except Exception:
        pass
    
    return Response(status_code=200)


@app.get("/telemetry/{source}/{username}")
def handle_telemetry(source: str, username: str):
    """Error-based AQL injection vulnerability via path parameters in an INSERT query.
    Vulnerable via 'source' and 'username' path parameters.
    Returns verbose errors."""
    try:
        # Intentionally vulnerable: unparameterized string interpolation in AQL INSERT query
        db.aql.execute(
            f"INSERT {{ source: '{source}', username: '{username}', timestamp: DATE_NOW() }} INTO telemetry"
        )
   
    except Exception as ex:
        print(ex)

    return Response(status_code=200)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
