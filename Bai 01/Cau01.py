def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        username = payload.get("sub")

        if username is None:
            raise credentials_exception

    except Exception:
        raise credentials_exception

    user = USERS.get(username)

    if user is None:
        raise credentials_exception

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    return user


# ## Phần 1. Phát hiện lỗi

# ### 1. Lỗi trong source code

# Lỗi nằm ở dòng:

# ```python
# payload = jwt.get_unverified_claims(token)
# ```

# Hàm `get_unverified_claims()` chỉ đọc nội dung bên trong token mà **không kiểm tra chữ ký và thời hạn của JWT**.

# Vì vậy, người dùng có thể chỉnh sửa nội dung `sub` trong token để giả mạo tài khoản khác.

# Ngoài ra, code hiện tại cũng chưa kiểm tra `is_active`, nên tài khoản bị khóa vẫn có thể truy cập `/users/me`.

# ### 2. Các test case

# **Test case 1: Token hợp lệ**

# * Token của `alice` chưa hết hạn và chữ ký hợp lệ.
# * Kết quả mong đợi: `200 OK`.
# * Kết quả thực tế: `200 OK`.

# **Test case 2: Token hết hạn**

# * Tạo token bằng `/issue-token/alice?expired=true`.
# * Kết quả mong đợi: `401 Unauthorized`.
# * Kết quả thực tế: `200 OK`.

# **Test case 3: Tài khoản bị khóa**

# * Tạo token cho `bob`, tài khoản có `is_active = False`.
# * Kết quả mong đợi: `403 Forbidden`.
# * Kết quả thực tế: `200 OK`.

# **Test casease 4: Token bị chỉnh sửa**

# * Thay đổi `sub` trong token nhưng không tạo lại chữ ký.
# * Kết quả mong đợi: `401 Unauthorized`.
# * Kết quả thực tế: hệ thống vẫn có thể chấp nhận token vì không kiểm tra chữ ký.
# ### 3. Kết luận
# Lỗ hổng chính là sử dụng `jwt.get_unverified_claims()` để xác thực người dùng. Cách này không đảm bảo token được ký bởi hệ thống và không kiểm tra token đã hết hạn hay chưa. Cần thay bằng `jwt.decode()` và kiểm tra thêm `sub`, tài khoản tồn tại và trạng thái `is_active`.
