from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer

app = FastAPI()

ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

TOKENS = {
    "admin-token": {
        "username": "admin01",
        "role": "admin",
        "is_active": True,
    },
    "user-token": {
        "username": "student01",
        "role": "user",
        "is_active": True,
    },
    "locked-token": {
        "username": "locked01",
        "role": "user",
        "is_active": False,
    },
}


@app.middleware("http")
async def authentication_middleware(request, call_next):
    if request.method == "OPTIONS":
        response = await call_next(request)
        response.headers["X-System-Name"] = "Learning Management System"
        return response

    if request.url.path == "/health":
        response = await call_next(request)
        response.headers["X-System-Name"] = "Learning Management System"
        return response

    if "authorization" not in request.headers:
        return JSONResponse(
            status_code=401,
            content={"detail": "Authorization header is required"},
        )

    response = await call_next(request)
    response.headers["X-System-Name"] = "Learning Management System"
    return response


def get_current_user(token: str = Depends(oauth2_scheme)):
    user = TOKENS.get(token)

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid token",
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="User account is inactive",
        )

    return user


def require_admin(current_user: dict = Depends(get_current_user)):
    if (
        current_user["role"] == "admin"
        and current_user["is_active"]
    ):
        return current_user

    raise HTTPException(
        status_code=403,
        detail="Admin permission required",
    )


@app.get("/health")
def health_check():
    return {"status": "UP"}


@app.get("/courses")
def get_courses(current_user: dict = Depends(get_current_user)):
    return {
        "items": [
            {"id": 1, "name": "FastAPI Basic"},
            {"id": 2, "name": "FastAPI Security"},
        ]
    }


@app.delete("/admin/courses/{course_id}")
def delete_course(
    course_id: int,
    current_user: dict = Depends(require_admin),
):
    return {
        "message": f"Course {course_id} has been deleted",
        "deleted_by": current_user["username"],
    }


# Phần 1. Phát hiện lỗi
# Lỗi điều kiện phân quyền trong require_admin()
# Code cũ dùng or current_user["is_active"].
# User có is_active = True vẫn được xóa khóa học.
# Test: user-token → kết quả sai 200 OK, đúng phải 403 Forbidden.

# Middleware yêu cầu Authorization với mọi request
# Middleware kiểm tra Authorization trước tất cả endpoint.
# /health không có JWT nên bị 401 Unauthorized.
# Test: GET /health → đúng phải 200 OK.

# Middleware chặn OPTIONS
# CORS preflight sử dụng phương thức OPTIONS.
# Middleware yêu cầu Authorization nên OPTIONS bị 401.
# Test: OPTIONS /courses → không được yêu cầu JWT.

# CORS cho phép mọi Origin
# Code cũ sử dụng allow_origins=["*"].
# Điều này cho phép mọi website kết nối.