from pydantic import BaseModel

class UserCreate(BaseModel):
    email: str
    password: str
    role: str = "user"  # default role

class UserLogin(BaseModel):
    email: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

# schemas.py
class UserResponse(BaseModel):
    id: int
    email: str
    role: str

    class Config:
        orm_mode = True

