import secrets
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from arq import ArqRedis, Retry
from src.core.security import verify_refresh_token, generate_access_token, generate_refresh_token
from src.modules.auth.schemas import AccessTokenPayload, RefreshTokenPayload
from src.modules.auth.models import User
from src.modules.auth.schemas import UserCreate
from src.core.security import hash_password
import resend
from src.core.config import settings
import asyncio


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    result = await db.execute(select(User).where(User.email == email))
    return result.scalar_one_or_none()

async def get_user_by_id(db: AsyncSession, user_id: int) -> User | None:
    result = await db.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()

async def create_user_account(db: AsyncSession, user_in: UserCreate) -> User:
    new_user = User(
        email=user_in.email,
        full_name=user_in.full_name,
        hashed_password=hash_password(user_in.password),
        is_verified=False
    )
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user) 
    
    return new_user

async def send_otp_email(ctx: dict, email: str, otp: str):
    resend.api_key = settings.RESEND_API_KEY

    params: resend.Emails.SendParams = {
        "from": f"FUZZ THE API <{settings.EMAIL_FROM}>",
        "to": [email],
        "subject": f"Your Verification Code: {otp}",
        "html": f"<p>Your verification code for <strong>FUZZ THE API</strong> is: <strong>{otp}</strong></p><p>Do not share this code with anyone.</p>",
    }

    try:
        await asyncio.to_thread(resend.Emails.send, params)
    except Exception as e:
        print(f"Failed to send OTP email: {e}")
        raise Retry(defer=ctx.get('job_try', 1) * 15)
        

async def generate_and_dispatch_otp(redis: ArqRedis, email: str) -> None:
    otp = "".join(str(secrets.randbelow(10)) for _ in range(6))
    print(otp)
    redis_key = f"auth:otp:{email}"
    await redis.setex(redis_key, 600, otp)
    
    await redis.enqueue_job(
        'send_otp_email', 
        email, 
        otp, 
        _queue_name="arq:email_queue"
    )

async def verify_and_burn_otp(redis: ArqRedis, email: str, provided_otp: str) -> bool:
    redis_key = f"auth:otp:{email}"
    stored_otp = await redis.get(redis_key)
    
    if stored_otp and stored_otp.decode("utf-8") == provided_otp:
        await redis.delete(redis_key) 
        return True
        
    return False

async def mark_user_verified(db: AsyncSession, user: User) -> None:
    user.is_verified = True
    await db.commit()

async def rotate_tokens(db: AsyncSession, refresh_token: str) -> dict:
    token_data = verify_refresh_token(refresh_token)
    user_id = token_data.get("id")
    
    user = await get_user_by_id(db, user_id)
    
    if not user:
        raise ValueError("User no longer exists.")
        
    if not user.is_active:
        raise ValueError("This account has been disabled.")

    access_payload = AccessTokenPayload(id=user.id, email=user.email, role=user.role)
    refresh_payload = RefreshTokenPayload(id=user.id, email=user.email)

    new_access_token = generate_access_token(access_payload)
    new_refresh_token = generate_refresh_token(refresh_payload)

    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer"
    }