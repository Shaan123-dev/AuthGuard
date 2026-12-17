"""Lab database: synthetic users and invoices with known ownership.

DATABASE_URL defaults to a local SQLite file so the lab runs without Docker;
set it to postgresql+psycopg://... to use the docker-compose PostgreSQL service.
"""
import os

from sqlalchemy import ForeignKey, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///./lab.db"))


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    username: Mapped[str] = mapped_column(primary_key=True)
    role: Mapped[str]
    token: Mapped[str] = mapped_column(unique=True)  # dummy lab token, never a real secret


class Invoice(Base):
    __tablename__ = "invoices"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner: Mapped[str] = mapped_column(ForeignKey("users.username"))
    amount: Mapped[float]


SEED_USERS = [("alice", "user", "alice-token"), ("bob", "user", "bob-token"), ("admin", "admin", "admin-token")]
SEED_INVOICES = [(1, "alice", 120.0), (2, "bob", 75.5)]


def init_db() -> None:
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        if s.get(User, "alice") is None:  # seed once; deterministic fixtures
            s.add_all(User(username=u, role=r, token=t) for u, r, t in SEED_USERS)
            s.add_all(Invoice(id=i, owner=o, amount=a) for i, o, a in SEED_INVOICES)
            s.commit()
