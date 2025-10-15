from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from jose import JWTError, jwt
from app import models, schemas, database, crud, security

# Create database tables
models.Base.metadata.create_all(bind=database.engine)

app = FastAPI()

# Security
bearer_scheme = HTTPBearer()

# Dependency: get DB session
def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Get current user from JWT
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db)
):
    token = credentials.credentials
    print("Received token:", token)  # Debug

    credentials_exception = HTTPException(
        status_code=401,
        detail="Invalid credentials",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        payload = jwt.decode(token, security.SECRET_KEY, algorithms=[security.ALGORITHM])
        print("Decoded payload:", payload)  # Debug
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
    except JWTError as e:
        print("JWT decode error:", e)  # Debug
        raise credentials_exception

    user = crud.get_user_by_email(db, email=email)
    if not user:
        print("User not found in DB")  # Debug
        raise credentials_exception

    print("Authenticated user:", user.email, "role:", user.role)  # Debug
    return user

# Role-based access
def role_required(required_role: str):
    def role_checker(user: models.User = Depends(get_current_user)):
        print(f"Checking role: required={required_role}, user={user.role}")  # Debug
        if user.role != required_role:
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return user
    return role_checker

# Routes
@app.post("/signup", response_model=schemas.UserResponse)
def signup(user: schemas.UserCreate, db: Session = Depends(get_db)):
    print("Received user:", user)  # Debug
    if crud.get_user_by_email(db, email=user.email):
        print("Email already exists:", user.email)  # Debug
        raise HTTPException(status_code=400, detail="Email already registered")
    new_user = crud.create_user(db, user)
    print("Created user:", new_user)  # Debug
    return new_user

@app.post("/login", response_model=schemas.Token)
def login(user: schemas.UserLogin, db: Session = Depends(get_db)):
    db_user = crud.get_user_by_email(db, email=user.email)
    if not db_user or not security.verify_password(user.password, db_user.hashed_password):
        raise HTTPException(status_code=400, detail="Invalid credentials")
    
    # Include role in JWT for easier debugging
    token = security.create_access_token({
        "sub": db_user.email,
        "role": db_user.role
    })

    return {"access_token": token, "token_type": "bearer"}

@app.get("/admin-only")
def admin_route(current_user: models.User = Depends(role_required("admin"))):
    return {"message": f"Hello Admin {current_user.email}"}

@app.get("/user-only")
def user_route(current_user: models.User = Depends(role_required("user"))):
    return {"message": f"Hello User {current_user.email}"}
