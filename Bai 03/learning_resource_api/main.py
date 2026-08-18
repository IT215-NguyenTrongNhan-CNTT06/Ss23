from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import uuid4
import time

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field, HttpUrl


app = FastAPI(title="Learning Resource API")

SECRET_KEY = "learning-resource-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

users = {
    "admin01": {
        "username": "admin01",
        "password": "123456",
        "role": "admin",
        "is_active": True,
    },
    "student01": {
        "username": "student01",
        "password": "123456",
        "role": "user",
        "is_active": True,
    },
    "student02": {
        "username": "student02",
        "password": "123456",
        "role": "user",
        "is_active": False,
    },
}

resources = [
    {
        "id": 1,
        "title": "JWT Authorization",
        "description": "Tài liệu hướng dẫn giải mã JWT",
        "url": "https://example.com/jwt.pdf",
        "is_published": True,
        "created_by": "admin01",
    },
    {
        "id": 2,
        "title": "FastAPI Security",
        "description": "Tài liệu bảo mật FastAPI",
        "url": "https://example.com/fastapi.pdf",
        "is_published": False,
        "created_by": "admin01",
    },
]

next_resource_id = 3


class LoginRequest(BaseModel):
    username: str
    password: str


class ResourceCreate(BaseModel):
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    url: HttpUrl
    is_published: bool = False


class ResourceResponse(BaseModel):
    id: int
    title: str
    description: str
    url: str
    is_published: bool
    created_by: str


def create_access_token(username: str, role: str):
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": username,
        "role": role,
        "exp": expire,
    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


@app.middleware("http")
async def request_middleware(request: Request, call_next):
    request_id = str(uuid4())
    start_time = time.perf_counter()

    response = await call_next(request)

    process_time = time.perf_counter() - start_time

    response.headers["X-Request-ID"] = request_id
    response.headers["X-Process-Time"] = f"{process_time:.6f}"

    print(
        f"request_id={request_id} "
        f"method={request.method} "
        f"path={request.url.path} "
        f"status={response.status_code} "
        f"process_time={process_time:.6f}s"
    )

    return response


def get_current_user(
    token: str = Depends(oauth2_scheme),
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )

        username = payload.get("sub")

        if not username:
            raise credentials_exception

    except JWTError:
        raise credentials_exception

    user = users.get(username)

    if user is None:
        raise credentials_exception

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    return user


def require_admin(
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin permission required",
        )

    return current_user


@app.post("/auth/login")
def login(data: LoginRequest):
    user = users.get(data.username)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if user["password"] != data.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    access_token = create_access_token(
        user["username"],
        user["role"],
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@app.get("/users/me")
def get_me(
    current_user: dict = Depends(get_current_user),
):
    return {
        "username": current_user["username"],
        "role": current_user["role"],
        "is_active": current_user["is_active"],
    }


@app.get("/resources", response_model=list[ResourceResponse])
def get_resources(
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] == "admin":
        return resources

    return [
        resource
        for resource in resources
        if resource["is_published"]
    ]


@app.get(
    "/resources/{resource_id}",
    response_model=ResourceResponse,
)
def get_resource(
    resource_id: int,
    current_user: dict = Depends(get_current_user),
):
    resource = next(
        (
            resource
            for resource in resources
            if resource["id"] == resource_id
        ),
        None,
    )

    if resource is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )

    if (
        current_user["role"] != "admin"
        and not resource["is_published"]
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )

    return resource


@app.post(
    "/resources",
    response_model=ResourceResponse,
)
def create_resource(
    data: ResourceCreate,
    current_user: dict = Depends(require_admin),
):
    global next_resource_id

    resource = {
        "id": next_resource_id,
        "title": data.title,
        "description": data.description,
        "url": str(data.url),
        "is_published": data.is_published,
        "created_by": current_user["username"],
    }

    resources.append(resource)
    next_resource_id += 1

    return resource


@app.patch(
    "/resources/{resource_id}/publish",
    response_model=ResourceResponse,
)
def publish_resource(
    resource_id: int,
    current_user: dict = Depends(require_admin),
):
    resource = next(
        (
            resource
            for resource in resources
            if resource["id"] == resource_id
        ),
        None,
    )

    if resource is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )

    resource["is_published"] = True

    return resource


@app.delete("/resources/{resource_id}")
def delete_resource(
    resource_id: int,
    current_user: dict = Depends(require_admin),
):
    resource_index = next(
        (
            index
            for index, resource in enumerate(resources)
            if resource["id"] == resource_id
        ),
        None,
    )

    if resource_index is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )

    deleted_resource = resources.pop(resource_index)

    return {
        "message": "Resource deleted successfully",
        "deleted_id": deleted_resource["id"],
        "deleted_by": current_user["username"],
    }


@app.get("/health")
def health():
    return {
        "status": "UP"
    }